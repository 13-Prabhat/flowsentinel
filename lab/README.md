# FlowSentinel Isolated Docker Attack Lab
Reference: FlowSentinel SRS v1.0 Section 5.13 (`FR-LAB-01`..`FR-LAB-05`) & Section 8.5 (`NFR-ETH-02`).
## Isolation & Safety Guarantees
- The Docker network `lab_internal` (`10.0.0.0/24`) is declared with `internal: true` in [docker-compose.yml](./docker-compose.yml), blocking all routing to the public internet and host LAN.
- Traffic generation scripts strictly validate target IPv4 addresses against `10.0.0.0/24` before opening any sockets (`NFR-ETH-02`).
- Only use this lab environment for defensive NIDS testing and dataset evaluation.
## Quick Start (One Documented Command)
Start the isolated victim (`10.0.0.20`), attacker (`10.0.0.5`), and packet capture sidecar:
```bash
./lab/run.sh up
```
Generate labelled attack and benign captures + ground-truth CSV (`lab/captures/labels.csv`):
```bash
./lab/run.sh generate all
```
Check container status or stop & clean up:
```bash
./lab/run.sh status
./lab/run.sh down
```
## Scenarios Generated
| Scenario | Description | Ground-Truth Label | Target |
|---|---|---|---|
| `benign` | Periodic web/HTTPS connections | `benign` | `10.0.0.20:8080/443` |
| `port_scan` | Sequential 80-port sweep | `port_scan` | `10.0.0.20:1000-1079` |
| `syn_flood` | High-rate half-open SYN burst | `syn_flood` | `10.0.0.20:8080` |
| `brute_force` | Repeated SSH login probes | `brute_force` | `10.0.0.20:22` |
## Output Artifacts
- `lab/captures/lab_capture.pcap`: Classic libpcap capture recorded on the victim interface.
- `lab/captures/labels.csv`: Ground-truth CSV (`attacker_ip,target_ip,attack_type,start_ts,end_ts,notes`) ready for `scripts/evaluate.py`.