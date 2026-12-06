# Security policy

This is an experimental 0.1.x policy library. It is not an isolation boundary and has not received an independent security audit. Only the current 0.1.x branch is intended for fixes; no response-time commitment is offered.

Once this repository is published and private vulnerability reporting is enabled, use GitHub's **Security > Report a vulnerability**. Do not open a public issue containing secrets or exploit details. If that channel is not available, request a private contact channel from the maintainer without disclosing the vulnerability publicly. Do not send real credentials.

Include the affected version, minimal synthetic reproduction, environment, expected boundary and observed result. Test only systems and files you control. See docs/THREAT_MODEL.md for known limits, including filesystem races, same-process bypasses and heuristic secret detection.
