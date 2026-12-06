# Threat model and limitations

## Intended use

Help a trusted, single-threaded application reject malformed or unwanted tool requests from an untrusted model. Trusted inputs: installed Python/package, policy configuration, human approval issuer, workspace root, recovery directory and audit storage. Assumed: no concurrent hostile filesystem mutation and no untrusted code running in the broker process.

## Boundaries

| Risk | Implemented | What remains the host's job |
|---|---|---|
| Shell injection | No shell strings accepted or executed; command default deny | Safe executor, trusted binaries, fixed environment/cwd, no shell, OS isolation |
| Traversal and links | Canonical path syntax and observed filesystem checks | Race-resistant handles and directory isolation |
| Unauthorized writes | Policy returns ask; exact-content approval tokens | Authenticated review, enforce result, atomic write protocol |
| Secret exposure | Sensitive path checks, heuristic text detection, minimal audit | Full output scanning, secret storage isolation, access control |
| Audit failure | Exceptions; CLI returns deny | Log before effects, abort on failure, protected external storage |
| Accidental overwrite | Recovery uses exclusive new-file creation | Independent versioned backups, restore rehearsals |

## Known bypasses and non-goals

- Calling Python filesystem/subprocess APIs directly bypasses every policy. Same-process hostile code can alter objects or issue its own approvals. A model with another unrestricted tool bypasses this package.
- Path checks and later opens are separate. A directory, link, mount or file can change between them (TOCTOU). Existing reparse points and hardlinks are refused, but there is no portable race-free Windows/POSIX filesystem boundary here. Do not expose I/O helpers to adversarial shared storage.
- An allowlisted program can run code indirectly, mutate files, use network access, or load malicious configuration. Exact matching is a policy primitive, not command semantic analysis. Shells, interpreters, build tools and package managers are especially risky.
- Approval state is volatile, single-threaded, and unbound to current file contents or executable hashes. Changing a file after review is not detected by the request digest. The executor must bind expected file versions if required. No distributed atomicity, revocation service or user authentication is included.
- Secret regexes have false positives and false negatives. Encoded, split, novel or innocently named credentials can pass. Read-policy approval is not an output scan. Avoid copying private data into a workspace at all.
- Audits contain only status/time/dry-run. They omit exact requests to reduce disclosure and are mutable by the same OS identity. A crash or disk failure can leave a partial line. No tamper evidence, retention service or transaction coupling is provided.
- Snapshots are in memory, text only, at most 1 MiB, and can disappear on process exit. Hashes catch accidental changes; they are not signatures. Recovery copies are not independent backups, fsync-guaranteed disaster recovery, or database rollback.
- JSON API size checks happen after Python objects exist. The CLI caps input at 1 MiB; service hosts must enforce their own transport sizes, deadlines and memory limits. No CPU/disk/network quotas are enforced by the library.

Use a disposable OS-isolated workspace with credentials, original projects and backups inaccessible to the agent. Test the whole broker/executor boundary before relying on it. The test suite is regression evidence, not a security certification.
