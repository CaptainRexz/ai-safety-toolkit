# Release notes

## 0.1.0 — initial experimental version, 2026-12-06

Initial implementation: strict request validation; default command denial with optional exact argv approval policy; protected-path checks; expiring single-use approvals; bounded metadata audit; heuristic secret handling; dry-run CLI; bounded snapshots and exclusive-create recovery.

Includes temporary-directory regression tests, packaging, Windows/Linux CI configuration, usage examples, contribution/security policies and an explicit threat model.

Approved for public source publication under MIT. No PyPI release is provided. No agent integrations, real command execution, OS sandbox, persistent approval service or production security audit is claimed. See docs/VALIDATION.md for observed test results and unrun checks.
