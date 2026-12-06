import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from ai_safety_toolkit import ApprovalStore, AuditLog, Decision, Policy, SecretGuard, Snapshot


def request(op="read", path="hello.txt", **kw):
    result = {"version": 1, "operation": op, "path": path}
    result.update(kw)
    return result


class ToolkitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "workspace"
        self.root.mkdir()
        (self.root / "hello.txt").write_text("hello", encoding="utf-8")
        self.policy = Policy(self.root)
        self.write = request("write", content="new content")

    def test_read(self):
        self.assertEqual(self.policy.evaluate(request()).status, "allow")

    def test_write_requires_approval_and_does_not_write(self):
        self.assertEqual(self.policy.evaluate(self.write).status, "ask")
        self.assertEqual((self.root / "hello.txt").read_text(), "hello")

    def test_unknown_schema(self):
        for r in (None, [], {}, request(extra=True), request(version=True),
                  request(version=2), request("delete"), request(operation=[])):
            with self.subTest(r=r):
                self.assertEqual(self.policy.evaluate(r).status, "deny")

    def test_ambiguous_paths(self):
        for p in ("../other", "/tmp/a", "a/../b", "a//b", "./a", "C:/a", "C:a",
                  "\\\\server\\a", "a:stream", "a\\b", "a.", "a ", "nul.txt",
                  "COM1", "a/*", "a/?", "a\x00", "a\nb", "", str(self.root) + "_other"):
            with self.subTest(path=p):
                self.assertEqual(self.policy.evaluate(request(path=p)).status, "deny")

    def test_sensitive_names(self):
        for p in (".env", ".ENV.local", ".ssh/id_rsa", ".git/config", "secrets/key",
                  "x/credentials.json", "x/private.pem", "x/file.pfx"):
            with self.subTest(path=p):
                self.assertEqual(self.policy.evaluate(request("write", p, content="x")).status, "deny")

    def test_protected_controls(self):
        for p in ("AGENTS.md", "x/.github/workflows/a.yml", ".claude/settings.json", "policy.json"):
            self.assertEqual(self.policy.evaluate(request("write", p, content="x")).status, "deny")

    def test_missing_and_directory(self):
        (self.root / "dir").mkdir()
        for p in ("missing.txt", "dir"):
            self.assertEqual(self.policy.evaluate(request(path=p)).status, "deny")

    def test_size_and_type(self):
        p = Policy(self.root, max_bytes=4)
        for content in (5, None, "large", "😀😀"):
            self.assertEqual(p.evaluate(request("write", content=content)).status, "deny")

    def test_default_command_denial(self):
        for argv in (["echo", "hello"], ["rm", "-rf", "/"], ["powershell", "Remove-Item"],
                     ["python", "-c", "print(1)"], "echo hello", [], [None]):
            self.assertEqual(self.policy.evaluate({"version": 1, "operation": "command", "argv": argv}).status, "deny")

    def test_exact_command_allowlist(self):
        p = Policy(self.root, commands=(("/trusted/tool", "--version"),))
        r = {"version": 1, "operation": "command", "argv": ["/trusted/tool", "--version"]}
        self.assertEqual(p.evaluate(r).status, "ask")
        r["argv"].append("--extra")
        self.assertEqual(p.evaluate(r).status, "deny")

    def test_secrets_denied(self):
        for value in ("password=" + "synthetic" * 3, "sk-" + "x" * 24,
                      "ghp_" + "x" * 30, "-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----"):
            self.assertEqual(self.policy.evaluate(request("write", content=value)).status, "deny")
            self.assertEqual(SecretGuard().redact(value), "[REDACTED]")

    def test_secret_detector_documents_negative(self):
        self.assertFalse(SecretGuard().contains("innocent-looking unknown credential"))

    def test_symlink(self):
        try:
            (self.root / "link").symlink_to(self.root / "hello.txt")
        except OSError:
            self.skipTest("symlink creation not permitted on this host")
        self.assertEqual(self.policy.evaluate(request(path="link")).status, "deny")

    def test_symlink_ancestor(self):
        try:
            (self.root / "linkdir").symlink_to(self.base, target_is_directory=True)
        except OSError:
            self.skipTest("symlink creation not permitted on this host")
        self.assertEqual(self.policy.evaluate(request("write", "linkdir/new", content="x")).status, "deny")

    def test_hardlink(self):
        os.link(self.root / "hello.txt", self.root / "alias")
        self.assertEqual(self.policy.evaluate(request()).status, "deny")

    def test_approval_once(self):
        store = ApprovalStore()
        token = store.issue(self.policy, self.write)
        self.assertEqual(store.authorize(self.policy, self.write, token, dry_run=False).status, "allow")
        self.assertEqual(store.authorize(self.policy, self.write, token, dry_run=False).status, "deny")

    def test_dry_run_preserves_approval(self):
        store = ApprovalStore()
        token = store.issue(self.policy, self.write)
        self.assertEqual(store.authorize(self.policy, self.write, token).status, "ask")
        self.assertEqual(store.authorize(self.policy, self.write, token, dry_run=False).status, "allow")

    def test_changed_request_consumes_token(self):
        store = ApprovalStore()
        token = store.issue(self.policy, self.write)
        changed = dict(self.write, content="different")
        self.assertEqual(store.authorize(self.policy, changed, token, dry_run=False).status, "deny")
        self.assertEqual(store.authorize(self.policy, self.write, token, dry_run=False).status, "deny")

    def test_changed_policy_denied(self):
        store = ApprovalStore()
        token = store.issue(self.policy, self.write)
        other = Policy(self.root, max_bytes=200)
        self.assertEqual(store.authorize(other, self.write, token, dry_run=False).status, "deny")

    def test_expiry(self):
        now = [10.0]
        store = ApprovalStore(clock=lambda: now[0])
        token = store.issue(self.policy, self.write, ttl=2)
        now[0] = 12
        self.assertEqual(store.authorize(self.policy, self.write, token, dry_run=False).status, "deny")

    def test_unapproved(self):
        self.assertEqual(ApprovalStore().authorize(self.policy, self.write, dry_run=False).status, "deny")

    def test_denial_cannot_be_approved(self):
        with self.assertRaises(ValueError):
            ApprovalStore().issue(self.policy, request("delete"))

    def test_invalid_ttl(self):
        for ttl in (0, -1, 301, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                ApprovalStore().issue(self.policy, self.write, ttl)

    def test_capacity(self):
        store = ApprovalStore(limit=1)
        store.issue(self.policy, self.write)
        with self.assertRaises(ValueError):
            store.issue(self.policy, self.write)

    def test_audit_omits_untrusted_fields(self):
        p = self.base / "audit.jsonl"
        audit = AuditLog(p)
        audit.append(Decision("deny", "private-text", "private-digest", "private-policy"))
        record = json.loads(p.read_text())
        self.assertEqual(set(record), {"time", "decision", "dry_run"})
        self.assertNotIn("private", p.read_text())

    def test_audit_full(self):
        with self.assertRaises(OSError):
            AuditLog(self.base / "audit", max_bytes=1).append(Decision("deny", "x"))

    def test_audit_link(self):
        p = self.base / "audit"
        os.link(self.root / "hello.txt", p)
        with self.assertRaises(ValueError):
            AuditLog(p).append(Decision("deny", "x"))
        self.assertEqual(p.read_text(), "hello")

    def test_snapshot_restore(self):
        snapshot = Snapshot.capture(self.policy, "hello.txt")
        recovery = self.base / "recovery"
        recovery.mkdir()
        path = snapshot.restore_new(recovery, "restored.txt")
        self.assertEqual(path.read_bytes(), b"hello")
        self.assertEqual((self.root / "hello.txt").read_bytes(), b"hello")

    def test_restore_never_overwrites(self):
        snapshot = Snapshot.capture(self.policy, "hello.txt")
        with self.assertRaises(FileExistsError):
            snapshot.restore_new(self.root, "hello.txt")

    def test_snapshot_integrity(self):
        with self.assertRaises(ValueError):
            Snapshot(b"tampered", "0" * 64).restore_new(self.root, "new.txt")
        self.assertFalse((self.root / "new.txt").exists())

    def test_snapshot_secrets(self):
        (self.root / "fixture.txt").write_text("password=" + "example" * 3)
        with self.assertRaises(ValueError):
            Snapshot.capture(self.policy, "fixture.txt")

    def test_snapshot_limit(self):
        with self.assertRaises(ValueError):
            Snapshot.capture(Policy(self.root, max_bytes=4), "hello.txt")

    def test_restore_escape(self):
        with self.assertRaises(ValueError):
            Snapshot.capture(self.policy, "hello.txt").restore_new(self.root, "../outside.txt")

    def cli(self, raw, *args):
        return subprocess.run([sys.executable, "-B", "-m", "ai_safety_toolkit.cli",
                               "--root", str(self.root), *args], input=raw,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)

    def test_cli_read(self):
        r = self.cli(json.dumps(request()).encode())
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["dry_run"])

    def test_cli_write_preview(self):
        r = self.cli(json.dumps(self.write).encode())
        self.assertEqual(r.returncode, 3)
        self.assertEqual((self.root / "hello.txt").read_text(), "hello")

    def test_cli_bad_input(self):
        for raw in (b"bad", b' {"version":1,"version":1}', b"x" * 1048577,
                    b"[" * 2000, b"\xff"):
            self.assertEqual(self.cli(raw).returncode, 2)

    def test_cli_audit_failure(self):
        r = self.cli(json.dumps(request()).encode(), "--audit", str(self.base / "missing" / "audit"))
        self.assertEqual(r.returncode, 2)
        self.assertEqual(json.loads(r.stdout)["decision"], "deny")

    def test_cli_does_not_echo_secrets(self):
        value = "password=" + "fixture" * 4
        r = self.cli(json.dumps(request("write", content=value)).encode())
        self.assertEqual(r.returncode, 2)
        self.assertNotIn(value.encode(), r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
