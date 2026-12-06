"""Check one JSON request from stdin. This entry point is always a dry run."""
import argparse
import json
import sys
from .core import AuditLog, Policy


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def main():
    parser = argparse.ArgumentParser(description="Policy dry-run; never executes commands or writes targets")
    parser.add_argument("--root", required=True)
    parser.add_argument("--audit", help="Optional trusted JSONL path; audit failure denies the check")
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("input too large")
        request = json.loads(raw, object_pairs_hook=unique_object)
        decision = Policy(args.root).evaluate(request)
        if args.audit:
            AuditLog(args.audit).append(decision)
        print(json.dumps({"decision": decision.status, "reason": decision.reason, "dry_run": True}))
        return {"allow": 0, "ask": 3, "deny": 2}[decision.status]
    except (ValueError, TypeError, OSError, RuntimeError, RecursionError):
        print('{"decision":"deny","reason":"invalid input or unavailable audit","dry_run":true}')
        return 2


if __name__ == "__main__":
    sys.exit(main())
