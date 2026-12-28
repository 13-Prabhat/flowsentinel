"""Labelled attack & benign traffic generator and ground-truth CSV writer for the Docker lab.

Reference: FlowSentinel SRS v1.0 Section 5.13 (FR-LAB-02, FR-LAB-04) & Section 8.5 (NFR-ETH-02).
Only runs against isolated lab container addresses (10.0.0.0/24).

Usage:
    python lab/scripts/generate_traffic.py --scenario all --out-csv lab/captures/labels.csv
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import socket
import sys
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final

LAB_SUBNET = ipaddress.ip_network("10.0.0.0/24")
DEFAULT_ATTACKER_IP: Final[str] = "10.0.0.5"
DEFAULT_VICTIM_IP: Final[str] = "10.0.0.20"
VALID_SCENARIOS: Final[tuple[str, ...]] = (
    "benign",
    "port_scan",
    "syn_flood",
    "brute_force",
    "all",
)


@dataclass(frozen=True, slots=True)
class LabLabelRecord:
    """Ground-truth label row written to lab capture CSVs (FR-LAB-04)."""

    attacker_ip: str
    target_ip: str
    attack_type: str
    start_ts: float
    end_ts: float
    notes: str = ""


def validate_lab_target(ip: str) -> None:
    """Ensure the IP address belongs to the isolated 10.0.0.0/24 lab subnet (NFR-ETH-02)."""
    addr = ipaddress.ip_address(ip)
    if addr not in LAB_SUBNET:
        raise ValueError(f"Target IP {ip} is outside the isolated lab subnet {LAB_SUBNET}.")


def _probe_tcp_port(target_ip: str, port: int, timeout_s: float = 0.05) -> None:
    """Send a short-lived TCP connection attempt inside the isolated lab network."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout_s)
        try:
            sock.connect((target_ip, port))
        except OSError:
            pass


def run_scenario(
    scenario: str,
    target_ip: str = DEFAULT_VICTIM_IP,
    attacker_ip: str = DEFAULT_ATTACKER_IP,
    dry_run: bool = False,
) -> list[LabLabelRecord]:
    """Execute one or all isolated lab scenarios and emit ground-truth labels (FR-LAB-02)."""
    if scenario not in VALID_SCENARIOS:
        raise ValueError(f"Unknown scenario '{scenario}'. Choose from {VALID_SCENARIOS}.")
    validate_lab_target(target_ip)
    validate_lab_target(attacker_ip)
    selected = (
        ("benign", "port_scan", "syn_flood", "brute_force") if scenario == "all" else (scenario,)
    )
    labels: list[LabLabelRecord] = []
    for mode in selected:
        start_ts = round(time.time(), 3)
        if not dry_run:
            if mode == "benign":
                for port in (8080, 8080, 8080, 443):
                    _probe_tcp_port(target_ip, port)
                    time.sleep(0.05)
            elif mode == "port_scan":
                for port in range(1000, 1080):
                    _probe_tcp_port(target_ip, port, timeout_s=0.01)
            elif mode == "syn_flood":
                for _ in range(250):
                    _probe_tcp_port(target_ip, 8080, timeout_s=0.005)
            elif mode == "brute_force":
                for _ in range(25):
                    _probe_tcp_port(target_ip, 22, timeout_s=0.02)
        end_ts = round(max(start_ts + 0.01, time.time()), 3)
        labels.append(
            LabLabelRecord(
                attacker_ip=attacker_ip if mode != "benign" else "10.0.0.10",
                target_ip=target_ip,
                attack_type=mode,
                start_ts=start_ts,
                end_ts=end_ts,
                notes="dry_run" if dry_run else "executed",
            )
        )
    return labels


def write_labels_csv(labels: Sequence[LabLabelRecord], csv_path: str | Path) -> Path:
    """Persist lab attack/benign ground-truth windows to CSV (FR-LAB-04)."""
    out = Path(csv_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["attacker_ip", "target_ip", "attack_type", "start_ts", "end_ts", "notes"]
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for item in labels:
            writer.writerow(asdict(item))
    return out


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for generating labelled isolated lab traffic and label CSV."""
    parser = argparse.ArgumentParser(description="Generate labelled FlowSentinel lab traffic.")
    parser.add_argument("--scenario", choices=VALID_SCENARIOS, default="all")
    parser.add_argument("--target-ip", default=DEFAULT_VICTIM_IP)
    parser.add_argument("--attacker-ip", default=DEFAULT_ATTACKER_IP)
    parser.add_argument("--out-csv", default="lab/captures/labels.csv")
    parser.add_argument("--dry-run", action="store_true", help="Emit label CSV without sockets.")
    args = parser.parse_args(argv)
    records = run_scenario(
        scenario=args.scenario,
        target_ip=args.target_ip,
        attacker_ip=args.attacker_ip,
        dry_run=args.dry_run,
    )
    out_file = write_labels_csv(records, args.out_csv)
    print(f"Recorded {len(records)} scenario window(s) to {out_file}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
