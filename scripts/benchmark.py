"""Pipeline throughput and peak memory benchmark tool.

Reference: FlowSentinel SRS v1.0 Section 5.14 (FR-EVL-04),
Section 8.1 (NFR-PERF-01, NFR-PERF-04, NFR-PERF-05), and Section 9.3 (AT-11).

Usage:
    python scripts/benchmark.py --packets 5000 --format json
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import time
import tracemalloc
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

from flowsentinel.detectors.rules.port_scan import PortScanDetector
from flowsentinel.features.flow import extract_flow_features
from flowsentinel.features.window import HostWindowManager
from flowsentinel.flows.table import FlowTable
from flowsentinel.parser.frames import parse_frame
from flowsentinel.parser.packet import Packet


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """Per-stage throughput and peak memory measurement summary (FR-EVL-04)."""

    packet_count: int
    flows_emitted: int
    parse_pps: float
    flow_table_pps: float
    feature_window_pps: float
    end_to_end_pps: float
    peak_memory_mb: float
    meets_nfr_perf_01: bool


def _build_benchmark_frame(sport: int, dport: int, payload_len: int = 64) -> bytes:
    """Construct minimal deterministic Ethernet+IPv4+TCP frame for synthetic benchmarking."""
    dst_mac = b"\x02\x00\x00\x00\x00\x02"
    src_mac = b"\x02\x00\x00\x00\x00\x01"
    eth = dst_mac + src_mac + b"\x08\x00"
    payload = b"A" * payload_len
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1000, 0, 5 << 4, 0x02, 64240, 0, 0) + payload
    total_len = 20 + len(tcp)
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0,
        0x4000,
        64,
        6,
        0,
        socket.inet_aton("10.0.0.1"),
        socket.inet_aton("10.0.0.20"),
    )
    return eth + ipv4 + tcp


def run_benchmark(packet_count: int = 2000) -> BenchmarkReport:
    """Benchmark parse, flow assembly, feature extraction, and peak memory (FR-EVL-04)."""
    if packet_count < 1:
        raise ValueError("packet_count must be >= 1")

    frames: list[tuple[float, bytes]] = [
        (float(i) * 0.0001, _build_benchmark_frame(40000 + (i % 500), 80 + (i % 20)))
        for i in range(packet_count)
    ]

    tracemalloc.start()
    start_parse = time.perf_counter()
    parsed_packets: list[Packet] = []
    for ts, raw in frames:
        pkt = parse_frame(raw, timestamp=ts)
        if pkt is not None:
            parsed_packets.append(pkt)
    parse_elapsed = max(1e-9, time.perf_counter() - start_parse)

    table = FlowTable()
    start_flow = time.perf_counter()
    emitted_flows = []
    for pkt in parsed_packets:
        emitted_flows.extend(table.process_packet(pkt))
    emitted_flows.extend(table.flush())
    flow_elapsed = max(1e-9, time.perf_counter() - start_flow)

    win_mgr = HostWindowManager()
    detector = PortScanDetector()
    start_feat = time.perf_counter()
    for pkt in parsed_packets:
        wf = win_mgr.update_from_packet(pkt)
        detector.evaluate(wf)
    for flow in emitted_flows:
        extract_flow_features(flow)
    feat_elapsed = max(1e-9, time.perf_counter() - start_feat)

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    total_elapsed = parse_elapsed + flow_elapsed + feat_elapsed
    n_parsed = len(parsed_packets)
    e2e_pps = n_parsed / total_elapsed

    return BenchmarkReport(
        packet_count=n_parsed,
        flows_emitted=len(emitted_flows),
        parse_pps=round(n_parsed / parse_elapsed, 2),
        flow_table_pps=round(n_parsed / flow_elapsed, 2),
        feature_window_pps=round(n_parsed / feat_elapsed, 2),
        end_to_end_pps=round(e2e_pps, 2),
        peak_memory_mb=round(peak_bytes / (1024.0 * 1024.0), 4),
        meets_nfr_perf_01=e2e_pps >= 20_000.0,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for FlowSentinel performance benchmarking."""
    parser = argparse.ArgumentParser(description="Benchmark FlowSentinel pipeline throughput.")
    parser.add_argument("--packets", type=int, default=2000, help="Number of synthetic packets.")
    parser.add_argument("--format", choices=["table", "json"], default="table")
    parser.add_argument("--out", default=None, help="Optional JSON output report path.")
    args = parser.parse_args(argv)

    report = run_benchmark(packet_count=args.packets)
    payload = asdict(report)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    if args.format == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(f"Packets:        {report.packet_count}")
        print(f"Parse Stage:    {report.parse_pps:,.1f} pkts/s")
        print(f"Flow Table:     {report.flow_table_pps:,.1f} pkts/s")
        print(f"Feature/Rules:  {report.feature_window_pps:,.1f} pkts/s")
        print(f"End-to-End:     {report.end_to_end_pps:,.1f} pkts/s")
        print(f"Peak Memory:    {report.peak_memory_mb:.4f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
