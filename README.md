# AI Safety Toolkit

A small Python policy library for developers building a trusted broker between an AI agent and local tools. It checks structured requests, requires approvals for effects, and provides recovery-copy helpers. **It is not a sandbox and does not execute commands.**

Status: **0.1.0 experimental**, not independently security audited. Python 3.12+. No runtime dependencies. Licensed under the [MIT license](LICENSE). There are no claimed users, adoption statistics, or promotion eligibility.

## What works

| Component | Behavior |
|---|---|
| Command validation | Reject all commands by default; trusted code may configure exact argv tuples, which still require approval |
| File policy | Relative paths only; reject traversal, protected names, observed symlinks/reparse points, hardlinks, and special files |
| Approvals | Trusted issuer, exact request and policy binding, expiry, one-use consumption; writes always ask |
| Secret protection | Small pattern detector, whole-message redaction on detection; metadata-only audit records |
| Audit | Bounded JSONL; CLI denies when requested audit cannot be written |
| Dry run | CLI only checks; library approval checks default to dry-run and do not consume approvals |
| Recovery | Bounded UTF-8 snapshot held in memory; hash check and exclusive creation of a recovery copy |

## Install from this reviewed checkout

```console
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install .
python -m unittest discover -s tests -v
```

This installs local code. There is no claimed PyPI release. Build dependencies may be downloaded by pip; runtime is standard-library only.

## Dry-run CLI

Create a disposable directory named `demo-workspace` containing `hello.txt`. Send one JSON object to stdin:

```json
{"version":1,"operation":"write","path":"hello.txt","content":"proposed replacement"}
```

```console
ai-safety-check --root demo-workspace < request.json
```

The redirection example is for shells supporting `<` (cmd.exe or POSIX shells). In PowerShell use `Get-Content -Raw request.json | ai-safety-check --root demo-workspace`.

Result: `ask`, exit code **3**, with no target modification. Exit **0** means policy allow, **2** means deny/error. No exit code means a tool was actually executed. `--audit /trusted/location/audit.jsonl` opts into a metadata-only audit write; dry-run can therefore write an audit record, but never the requested target. Keep audit outside agent-writable paths.

## Python API

```python
from ai_safety_toolkit import Policy, ApprovalStore

policy = Policy("demo-workspace")
request = {"version": 1, "operation": "write",
           "path": "hello.txt", "content": "proposed replacement"}
assert policy.evaluate(request).status == "ask"
approvals = ApprovalStore()
# Only after your authenticated human reviewer reviews this exact request:
token = approvals.issue(policy, request, ttl=60)
decision = approvals.authorize(policy, request, token, dry_run=False)
assert decision.status == "allow"
# This consumes approval; it does not perform the write.
```

For a runnable demonstration entirely inside a temporary directory: `python examples/demo.py`.

## Integration requirements

The broker must own policy configuration, approvals, audit and the executor. The model must not be able to call `issue`, modify those objects, or bypass the broker. Freeze/copy each request before review and execution. Serialize access, reevaluate at execution, and abort on audit failure. Revalidate file state and scan read outputs before returning them; `evaluate(read)` checks the path, **not contents or output size**. Map resource IDs in the broker if models should not select arbitrary workspace paths.

Exact argv matching does not establish that a program is safe. A binary can change, interpret arguments as code, load plugins, read environment variables or follow repository configuration. This package does not supply a subprocess executor, shell parser, authentication service, persistent approval database, network filter, or resource sandbox. Use OS isolation and independent backups. See [threat model](docs/THREAT_MODEL.md) before integration.

## Documentation

- [API and request schema](docs/API.md)
- [Threat model and bypass limitations](docs/THREAT_MODEL.md)
- [Existing solutions and scope](docs/RESEARCH.md)
- [Provenance and license](docs/PROVENANCE.md)
- [Validation evidence](docs/VALIDATION.md)
- [Release notes](CHANGELOG.md), [contributing](CONTRIBUTING.md), [security](SECURITY.md)
