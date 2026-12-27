 ADR-0001: Core Architecture, Dependency Direction, Scapy Isolation, and Hybrid Detection
- **Status:** Accepted
- **Date:** 2026-12-20
- **SRS References:** `FR-DEV-10`, `NFR-ETH-03`, `NFR-ETH-04`, `NFR-ETH-05`, `NFR-MNT-03`, `NFR-SCL-02`
## Context
FlowSentinel aims to be an MIT-licensed, explainable, auditable NIDS suitable for desktop/segment deployments (`2–4` CPU cores, `4–8 GB` RAM) without requiring deep packet inspection, proprietary SaaS backends, or fragile runtime dependencies.
## Decisions
### 1. One-Direction Layered Module Graph (`NFR-MNT-03`)
Core package dependencies flow strictly in one direction with zero circular imports:
```
parser -> flows -> features -> detectors -> explain -> alerts -> api