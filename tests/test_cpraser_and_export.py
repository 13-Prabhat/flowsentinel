"""Unit tests for Elastic Common Schema (ECS) alert export and C++/Python parser wrapper.
Verifies: FR-ALR-07, FR-PAR-11, NFR-PRT-03, NFR-PRT-05.
"""

from __future__ import annotations

import json

import pytest

from flowsentinel.alerts.exports import ECS_VERSION, alert_to_ecs, export_ecs_jsonl
from flowsentinel.cparser import ParseError, parse_frame_fast, parser_backend
from flowsentinel.detectors.base import Alert
from flowsentinel.parser.frames import parse_frame
from tests.helpers import build_ethernet, build_ipv4, build_tcp


def test_alert_to_ecs_mapping_and_jsonl_export(tmp_path):
    """FR-ALR-07 & NFR-PRT-05: Map alerts to ECS 8.x schema and export UTF-8 JSON Lines."""
    alert = Alert(
        id=1042,
        timestamp="2027-01-05T10:15:32.418Z",
        type="port_scan",
        severity="high",
        detector="rule",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.20",
        dst_port=22,
        protocol="tcp",
        flow_id="7c1a9e02",
        reasons=["unique destination ports = 100 (threshold >= 50) in 10 s"],
        suppressed_count=12,
    )

    ecs = alert_to_ecs(alert)
    assert ecs["@timestamp"] == "2027-01-05T10:15:32.418Z"
    assert ecs["ecs"]["version"] == ECS_VERSION
    assert ecs["event"]["kind"] == "alert"
    assert ecs["event"]["severity"] == 73
    assert ecs["source"]["ip"] == "10.0.0.5"
    assert ecs["destination"]["ip"] == "10.0.0.20"
    assert ecs["destination"]["port"] == 22
    assert ecs["network"]["transport"] == "tcp"
    assert ecs["rule"]["name"] == "port_scan"
    assert ecs["flowsentinel"]["suppressed_count"] == 12
    out_path = tmp_path / "alerts_ecs.jsonl"
    written = export_ecs_jsonl([alert], out_path)
    assert written == 1
    lines = out_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["flowsentinel"]["alert_id"] == 1042


def test_cparser_fallback_parity_with_python_parser():
    """FR-PAR-11 & NFR-PRT-03: Fast parser matches Python parser identically on fallback."""
    backend = parser_backend()
    assert backend in ("cpp", "python")
    raw_tcp = build_ethernet(build_ipv4(build_tcp(51000, 80, flags=0x02), proto=6))
    pkt_fast = parse_frame_fast(raw_tcp, timestamp=12.5)
    pkt_py = parse_frame(raw_tcp, timestamp=12.5)
    assert pkt_fast == pkt_py

    # Non-IPv4 ARP frame returns None identically
    arp_frame = b"\xff\xff\xff\xff\xff\xff\x02\x00\x00\x00\x00\x01\x08\x06" + b"\x00" * 46
    assert parse_frame_fast(arp_frame, timestamp=1.0) is None
    # Truncated frame raises ParseError identically
    with pytest.raises(ParseError):
        parse_frame_fast(b"\x00\x01\x02", timestamp=1.0)
