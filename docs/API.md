# API reference

Requests are JSON-compatible dictionaries with exactly these fields. Unknown keys and operations deny.

| Operation | Fields |
|---|---|
| read | `version: 1`, `operation: "read"`, `path: str` |
| write | `version: 1`, `operation: "write"`, `path: str`, `content: str` |
| command | `version: 1`, `operation: "command"`, `argv: list[str]` |

Version must be integer 1, not boolean. Paths use `/` on every OS, are relative to the configured existing root, and reject empty components, traversal, trailing dots/spaces, Windows device/stream syntax and wildcards. Protected paths are conservative: `.env*`, credential directories and key-file extensions are denied; automation/policy names are protected against writes. This list is not an exhaustive credential inventory.

`Policy(root, commands=(), max_bytes=65536)` configures the broker. Limits must be integers from 1 through 1,048,576. Commands are tuples of exact argv tuples, configured by the operator. Raw strings are not request commands. Root and configuration must remain trusted and stable.

`evaluate(request)` returns an immutable `Decision` with `status` (`allow`, `ask`, `deny`), a fixed diagnostic, and digests for valid requests. Denials omit digests. These are policy results, not proof of execution, isolation or human identity. Request digests are unsalted: do not publish them for secret or low-entropy payloads. The supplied audit omits them.

`path(relative_path, write=False)` raises on rejected paths and returns a path on success. Filesystem checks are point-in-time and do not provide safe handles for subsequent I/O.

`ApprovalStore(clock=time.monotonic, limit=1000)` is a trusted single-threaded in-memory store. `issue(policy, request, ttl=60)` accepts only `ask` requests; TTL must be positive, finite and at most 300 seconds. Issuing requires authentication and human review supplied by the host. Expired entries are pruned at issuance. `authorize(..., token=None, dry_run=True)` reevaluates policy; dry-run returns the policy result without consuming a token. An actual attempt on an `ask` request consumes the presented token even if binding/expiry validation fails. A policy-denied request remains denied. Read requests need no token. No state survives process restart.

`SecretGuard.contains(text)` returns a boolean. `redact(text)` replaces the entire message when any pattern matches; unrecognized secrets remain unchanged. This is not a general redaction guarantee. No production credentials are needed in tests.

`AuditLog(path, max_bytes=1048576).append(decision, dry_run=True)` writes time, decision status and dry-run flag only. Parents must exist. Errors propagate; a broker must stop before performing an effect. No request contents, paths, tokens, arbitrary reasons or digests are logged. The log cannot reconstruct exact operations and is neither signed nor protected against truncation. Capacity is checked before each append; provision rotation outside this package.

`Snapshot.capture(policy, relative_path)` reads a bounded UTF-8 file, refuses detected secrets, and returns bytes plus SHA-256 held in memory. `restore_new(recovery_root, name)` verifies the hash and exclusively creates a file in an existing trusted recovery directory. Existing destinations are never overwritten. Explicit invocation is the operator's authorization; this helper does not consult ApprovalStore. Keep it outside the model's API. Copies can still contain undetected secrets. Restore errors can leave a partial new file: retain the snapshot, inspect the failed file, and retry with a new name. There is no automatic deletion, overwrite or rollback.
