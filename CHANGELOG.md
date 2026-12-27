# Changelog
All notable changes to **FlowSentinel** are documented in this file.
The format adheres to [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`FR-DEV-09`).
## [Unreleased] — Milestone 4 (v1.0.0 Target)
### Added
- Live network interface capture engine with bounded thread queue, non-blocking drops, and interface discovery (`src/flowsentinel/capture/live.py`).
- Population Stability Index (PSI) 10-minute feature drift monitoring (`src/flowsentinel/drift.py`).
- REST API service with constant-time bearer auth, loopback bind policy, standard `{error, field}` responses, and OpenAPI schema (`src/flowsentinel/api/`).
- Zero-CDN, offline analyst Web Dashboard with 5-second auto-refresh, severity badges, top-talker summary, and keyboard triage (`src/flowsentinel/dashboard/`).
- Optional C++17 `pybind11` fast frame parser (`src/flowsentinel/cparser/frame_parser.cpp`) with automatic pure-Python fallback (`src/flowsentinel/cparser/__init__.py`).
- Elastic Common Schema (ECS) JSON Lines alert exporter (`src/flowsentinel/alerts/export.py`).
- Pipeline throughput and peak memory benchmark script (`scripts/benchmark.py`).
- End-to-end stateful `DetectionPipeline` orchestrator (`src/flowsentinel/pipeline.py`).
- Security reporting policy (`SECURITY.md`), Dependabot automation (`.github/dependabot.yml`), and Architecture Decision Records (`docs/adr/`).
## [0.3.0] — Milestone 3 (Machine Learning & Explainability)
### Added
- Unsupervised Isolation Forest detector with SRS Appendix A.4 anomaly scoring and FPR threshold tuning (`src/flowsentinel/detectors/ml/isolation_forest.py`).
- Supervised Random Forest / optional XGBoost classifier supporting class weights, oversampling, and undersampling (`src/flowsentinel/detectors/ml/supervised.py`).
- Model metadata JSON sidecar and SHA-256 anti-tamper verification (`src/flowsentinel/detectors/ml/model.py`).
- Hybrid Rule + ML detection engine (`src/flowsentinel/detectors/hybrid.py`).
- Plain-language explainability templates (`src/flowsentinel/explain/templates.py`) and latency-bounded SHAP/baseline attribution engine (`src/flowsentinel/explain/engine.py`).
- Reproducible training (`scripts/train.py`) and time-aware / attack-type-aware evaluation reporting (`scripts/evaluate.py`).
## [0.2.0] — Milestone 2 (Rule Detectors, Lab & Alert Storage)
### Added
- Per-source sliding-window feature extractor and Shannon destination port entropy (`src/flowsentinel/features/window.py`).
- Transparent rule detectors: Port Scan, SYN Flood, Brute Force, Host Sweep (`src/flowsentinel/detectors/rules/`).
- Alert cooldown deduplication (`src/flowsentinel/alerts/dedup.py`) and atomic SQLite WAL alert store with retention purge, querying, and JSONL/CSV export (`src/flowsentinel/alerts/store.py`).
- Hierarchical YAML config loader with environment and CLI overrides (`src/flowsentinel/config.py`) and thread-safe telemetry counters (`src/flowsentinel/monitoring.py`).
- Isolated Docker Compose attack lab (`lab/docker-compose.yml`, `lab/scripts/generate_traffic.py`, `lab/run.sh`).
## [0.1.0] — Milestone 1 (Foundations)
### Added
- Pure-Python Ethernet II, 802.1Q VLAN, IPv4, TCP, UDP, and ICMP parser (`src/flowsentinel/parser/frames.py`, `packet.py`) and classic libpcap reader (`pcap.py`).
- Scapy parser parity verification and anonymized PCAP fixture generator (`scripts/scrub_pcap.py`, `tests/test_fixture_crosscheck.py`).