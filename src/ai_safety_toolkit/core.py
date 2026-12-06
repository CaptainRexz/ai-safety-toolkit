"""Trusted, single-process policy primitives. No commands are executed."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import time
from typing import Callable


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True, allow_nan=False).encode()).hexdigest()


class SecretGuard:
    """Small heuristic detector; never returns matched text. Not comprehensive."""
    patterns = (
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16})\b"),
        re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
        re.compile(r"(?i)\b(?:api[_-]?key|password|secret|access[_-]?token)\s*[:=]\s*[\"']?[^\s\"']{8,}"),
    )

    def contains(self, text: str) -> bool:
        return any(p.search(text) for p in self.patterns)

    def redact(self, text: str) -> str:
        # Discard the entire message when detected: private-key bodies and
        # multiline credentials must not survive a partial replacement.
        return "[REDACTED]" if self.contains(text) else text


@dataclass(frozen=True)
class Decision:
    status: str
    reason: str
    request_digest: str | None = None
    policy_digest: str | None = None


class Policy:
    """Immutable configuration by convention; construct only in a trusted broker.

    Command allowlists contain exact argv tuples, never prefixes. All writes
    require approval. This class never reads file contents or executes requests.
    """
    sensitive = frozenset({".git", ".ssh", ".aws", ".azure", ".gnupg",
                           "secrets", "credentials", "credentials.json"})
    controls = frozenset({".github", ".claude", ".codex", "agents.md", "claude.md",
                          ".mcp.json", "policy.json"})

    def __init__(self, root: str | Path, commands: tuple[tuple[str, ...], ...] = (),
                 max_bytes: int = 65536):
        if type(max_bytes) is not int or not 1 <= max_bytes <= 1048576:
            raise ValueError("invalid limit")
        self.root = Path(root).absolute()
        self._check_components(self.root)
        if not self.root.is_dir():
            raise ValueError("root must be an existing directory")
        self.commands = tuple(tuple(c) for c in commands)
        if any(not c or any(not isinstance(a, str) or not a or "\x00" in a
                            for a in c) for c in self.commands):
            raise ValueError("commands must be nonempty argv sequences")
        self.max_bytes = max_bytes
        self.secrets = SecretGuard()

    @property
    def fingerprint(self) -> str:
        return digest({"root": str(self.root), "commands": self.commands,
                       "max_bytes": self.max_bytes, "rules": "0.1.0"})

    @staticmethod
    def _check_components(path: Path) -> None:
        for p in (*reversed(path.parents), path):
            try:
                info = p.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("links and reparse points forbidden")
            if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
                raise ValueError("hardlinks forbidden")
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                raise ValueError("special files forbidden")

    def path(self, value: str, write: bool = False) -> Path:
        if not isinstance(value, str) or not value or len(value) > 2048:
            raise ValueError("invalid path")
        if any(ord(c) < 32 for c in value) or any(c in value for c in '\\:*?"<>|'):
            raise ValueError("ambiguous path")
        parts = value.split("/")
        if any(p in ("", ".", "..") or p.endswith((" ", ".")) for p in parts):
            raise ValueError("path must be canonical and relative")
        lower = [p.lower() for p in parts]
        devices = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(10)),
                   *(f"lpt{i}" for i in range(10))}
        if any(p.split(".")[0] in devices or p.startswith(".env") or
               p in self.sensitive or p.endswith((".pem", ".key", ".p12", ".pfx"))
               for p in lower):
            raise ValueError("sensitive path")
        if write and any(p in self.controls for p in lower):
            raise ValueError("protected control path")
        target = self.root.joinpath(*parts)
        self._check_components(target)
        target.resolve().relative_to(self.root.resolve())
        if target.exists() and not target.is_file():
            raise ValueError("regular files only")
        return target

    def evaluate(self, request: object) -> Decision:
        try:
            if not isinstance(request, dict):
                raise ValueError("schema")
            op = request.get("operation")
            fields = {"read": {"version", "operation", "path"},
                      "write": {"version", "operation", "path", "content"},
                      "command": {"version", "operation", "argv"}}
            if not isinstance(op, str) or op not in fields or set(request) != fields[op]:
                raise ValueError("schema")
            if type(request["version"]) is not int or request["version"] != 1:
                raise ValueError("schema")
            serialized = json.dumps(request, ensure_ascii=True, allow_nan=False)
            if len(serialized) > self.max_bytes * 12 + 4096:
                raise ValueError("request size")
            if self.secrets.contains(serialized):
                raise ValueError("possible secret")
            status, reason = "allow", "scoped read"
            if op == "command":
                argv = request["argv"]
                if not isinstance(argv, list) or not argv or len(argv) > 64 or any(
                    not isinstance(a, str) or not a or "\x00" in a for a in argv
                ):
                    raise ValueError("argv schema")
                if tuple(argv) not in self.commands:
                    raise ValueError("command not allowlisted")
                status, reason = "ask", "exact command requires approval"
            else:
                p = self.path(request["path"], write=op == "write")
                if op == "read" and not p.is_file():
                    raise ValueError("missing file")
                if op == "write":
                    content = request["content"]
                    if not isinstance(content, str) or len(content.encode("utf-8")) > self.max_bytes:
                        raise ValueError("content size or type")
                    status, reason = "ask", "exact write requires approval"
            return Decision(status, reason, digest(request), self.fingerprint)
        except (ValueError, TypeError, OSError, RuntimeError, OverflowError):
            # No attacker-controlled error text or request values in diagnostics.
            return Decision("deny", "invalid, protected, or unsupported request")


class ApprovalStore:
    """In-memory, one-use approvals. Only a trusted human-facing broker may issue.

    No authentication is supplied here. Single-threaded and restart-volatile.
    Dry-run never consumes a token. Never give this object to an untrusted agent.
    """
    def __init__(self, clock: Callable[[], float] = time.monotonic, limit: int = 1000):
        if type(limit) is not int or limit < 1:
            raise ValueError("invalid capacity")
        self.clock, self.limit = clock, limit
        self._tokens: dict[str, tuple[str, str, float]] = {}

    def issue(self, policy: Policy, request: dict, ttl: float = 60) -> str:
        d = policy.evaluate(request)
        if d.status != "ask" or not math.isfinite(ttl) or not 0 < ttl <= 300:
            raise ValueError("request cannot be approved")
        now = self.clock()
        self._tokens = {k: v for k, v in self._tokens.items() if v[2] > now}
        if len(self._tokens) >= self.limit:
            raise ValueError("approval capacity")
        token = secrets.token_urlsafe(32)
        self._tokens[token] = (d.request_digest, d.policy_digest, now + ttl)
        return token

    def authorize(self, policy: Policy, request: dict, token: str | None = None,
                  *, dry_run: bool = True) -> Decision:
        d = policy.evaluate(request)
        if d.status != "ask" or dry_run:
            return d
        entry = self._tokens.pop(token, None) if isinstance(token, str) else None
        if not entry or entry[:2] != (d.request_digest, d.policy_digest) or entry[2] <= self.clock():
            return Decision("deny", "approval missing, changed, expired, or consumed")
        return Decision("allow", "approval consumed", d.request_digest, d.policy_digest)


class AuditLog:
    """Bounded metadata-only JSONL. Trusted location; not tamperproof or concurrent."""
    def __init__(self, path: str | Path, max_bytes: int = 1048576):
        if type(max_bytes) is not int or max_bytes < 1:
            raise ValueError("invalid audit capacity")
        self.path, self.max_bytes = Path(path).absolute(), max_bytes

    def append(self, decision: Decision, *, dry_run: bool = True) -> None:
        if decision.status not in ("allow", "ask", "deny"):
            raise ValueError("invalid decision")
        # Even forged Decision fields cannot inject strings into audit records.
        line = (json.dumps({"time": time.time(), "decision": decision.status,
                            "dry_run": bool(dry_run)}) + "\n").encode()
        Policy._check_components(self.path)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size + len(line) > self.max_bytes:
                raise OSError("audit unavailable or full")
            if os.write(fd, line) != len(line):
                raise OSError("incomplete audit write")
            os.fsync(fd)
        finally:
            os.close(fd)
