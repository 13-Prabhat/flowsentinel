# Security Policy
Reference: FlowSentinel SRS v1.0 `FR-DEV-08` and Section 8.4 (`NFR-SEC-01`..`NFR-SEC-08`).
## Supported Versions
| Version | Security Updates |
|---|---|
| `0.3.x` / `agent-dev` | Actively maintained |
| `< 0.1.0` | Unsupported pre-baseline prototypes |
## Reporting a Vulnerability
Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, report security findings responsibly via GitHub Private Security Advisories on the repository (`github.com/13-Prabhat/flowsentinel/security/advisories/new`) or contact the maintainer directly.
Please include:
1. Affected module or endpoint (e.g., parser, YAML config loader, model verifier, REST API).
2. Minimal steps or synthetic malformed input to reproduce the issue.
3. Observed impact (e.g., uncaught exception, path traversal, auth bypass, memory exhaustion).
We aim to acknowledge reports within **72 hours** and issue a patch release once verified.
## Security Design Controls
- **Zero-Payload Metadata Analysis (`NFR-SEC-05`, `FR-ML-10`):** FlowSentinel inspects packet headers and flow statistics only. Packet payload bytes are never persisted by default or passed into ML scoring.
- **Anti-Tamper Model Loading (`FR-ML-07`, `NFR-SEC-02`):** Model binaries are loaded only from trusted local paths after constant-time SHA-256 verification against their JSON metadata sidecar. Tampered files are rejected prior to deserialization.
- **Safe Configuration Parsing (`FR-CFG-04`, `NFR-SEC-01`):** YAML configs are parsed strictly via `yaml.safe_load`.
- **Loopback API Default & Token Auth (`FR-API-04`, `FR-API-05`, `NFR-SEC-03`):** The REST API binds strictly to `127.0.0.1` by default. Remote binding requires an explicit `--allow-remote` flag and a non-empty bearer token verified in constant time (`hmac.compare_digest`).
- **Least Privilege (`NFR-SEC-08`):** Offline PCAP analysis (`analyze`), training (`train`), evaluation (`evaluate`), and reporting run without elevated privileges. Administrator/`CAP_NET_RAW` rights are required solely for live NIC capture (`capture`).