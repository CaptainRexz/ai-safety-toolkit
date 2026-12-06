# Existing solutions and rationale

Sources reviewed 2026-12-06. These are design references; no upstream implementation was copied.

| Solution | Relevant capability | Relationship to this project |
|---|---|---|
| [Open Policy Agent](https://www.openpolicyagent.org/docs/agent-tool-calling) | Structured tool-call decisions evaluated by a separate enforcement harness | Prefer OPA for a general policy language or centralized policy management. This project supplies a small Python API with no runtime dependencies. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Purpose-built secret detection for files and Git history | Use a dedicated scanner for repository release review. Our few runtime patterns do not replace it. |
| [OWASP AI Agent Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) | Least privilege, tool authorization, approval integrity, testing and monitoring guidance | Informs fail-closed defaults and explicit trust assumptions; not a certification. |
| [AISI Inspect Sandboxing Toolkit](https://www.aisi.gov.uk/blog/the-inspect-sandboxing-toolkit-scalable-and-secure-ai-agent-evaluations) | Isolated execution environments for evaluations | Addresses a different layer: actual environment isolation, which this library does not implement. |

The modest contribution is a readable, tested starting point for local tool brokers: strict request schemas, conservative paths, one-use approvals, private-by-default audit records, and non-overwriting recovery copies. No claim of novel security research, superior protection or production adoption is made.
