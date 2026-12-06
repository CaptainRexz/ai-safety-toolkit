# Validation record

Date: 2026-12-06. Host: Windows, CPython 3.12.0. Tests use temporary directories and synthetic secrets; dangerous commands are data and never executed. No original project tests, trading integrations or live accounts were invoked.

Initial source run: 38 tests discovered; 36 passed, 2 skipped. Both skips require permission to create Windows symlinks. Hardlink rejection passed. No failing tests. Covered malformed requests, traversal/device/stream paths, sensitive/control paths, command default denial and exact matching, size limits, secret patterns/redaction, approval binding/expiry/reuse/capacity, audit privacy/failure, recovery integrity/overwrite refusal and CLI behavior.

Packaging: source distribution and wheel built successfully with `build 1.6.1`, `setuptools 84.2.1` and `wheel 0.48.0`, using `python -m build --no-isolation` from a temporary source copy. The wheel installed offline with `--no-index --no-deps` into a fresh virtual environment. The installed package completed 38 tests: 36 passed and the same 2 symlink tests skipped. The installed CLI entry point and temporary-directory demo passed; the recovery copy matched the original fixture.

Publication scan: detect-secrets 1.5.0 scanned all candidate repository files with `--no-verify` (no credential-validation network calls). One finding: the intentionally synthetic private-key header in `tests/test_toolkit.py`. Reviewed as a test fixture, not a real key. No other findings. This scanner result does not prove that all possible secrets are absent.

CI is configured for Windows/Linux and Python 3.12/3.13. At preparation time, remote CI had not run. See the repository's Actions tab for subsequent runs. Linux should exercise the symlink tests, but no Linux result is claimed in this preparation record. No live Claude/Codex adapter or adversarial OS sandbox test has been run.

All test evidence is bounded by docs/THREAT_MODEL.md. This is not penetration-test certification or a guarantee that unknown secrets will be detected.
