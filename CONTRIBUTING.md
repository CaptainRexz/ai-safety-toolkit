# Contributing

Use Python 3.12 or newer in a virtual environment. Install with `python -m pip install .`, then run `python -m unittest discover -s tests -v`. After edits, reinstall or use an editable install. Build with `python -m pip install build` and `python -m build`.

Describe the concrete problem, trust assumptions, behavior change and validation in a pull request. Add regression tests for security behavior; use temporary directories and fabricated credentials. Never run destructive command fixtures: test their rejection as data. No tests should contact brokers, external APIs, real user data or live accounts.

Keep dependencies minimal. Document bypass limitations and public API changes. Submit only code you are authorized to contribute under the repository license. Do not copy private projects, strategies, school/employer work, or proprietary snippets. Disclose substantial AI assistance and review the resulting code. Report vulnerabilities privately as described in SECURITY.md.
