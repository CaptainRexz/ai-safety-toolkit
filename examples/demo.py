"""Safe demonstration: all fixture I/O happens in a disposable directory."""
from pathlib import Path
import tempfile
from ai_safety_toolkit import ApprovalStore, AuditLog, Policy, Snapshot


def main():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp) / "workspace"
        recovery = Path(temp) / "recovery"
        root.mkdir()
        recovery.mkdir()
        (root / "notes.txt").write_text("original notes", encoding="utf-8")
        policy = Policy(root)
        request = {"version": 1, "operation": "write", "path": "notes.txt", "content": "review me"}
        store = ApprovalStore()
        decision = store.authorize(policy, request)
        AuditLog(Path(temp) / "audit.jsonl").append(decision)
        print("Dry-run:", decision.status)
        copy = Snapshot.capture(policy, "notes.txt").restore_new(recovery, "notes-copy.txt")
        print("Recovery copy matches:", copy.read_bytes() == (root / "notes.txt").read_bytes())
        print("No proposed write or command was executed.")


if __name__ == "__main__":
    main()
