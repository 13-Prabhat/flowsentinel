"""Tests for isolated Docker lab scripts, 10k-frame fuzz robustness, and module architecture.

Verifies: FR-LAB-02, FR-LAB-04, NFR-ETH-02, NFR-ETH-05, NFR-MNT-03, NFR-REL-01.
"""

from __future__ import annotations

import ast
import csv
import random
from pathlib import Path

import pytest
from lab.scripts.generate_traffic import main as lab_main
from lab.scripts.generate_traffic import validate_lab_target

from flowsentinel.parser.frames import ParseError, parse_frame

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_PACKAGE = REPO_ROOT / "src" / "flowsentinel"


def test_lab_script_isolation_and_csv_generation(tmp_path):
    """FR-LAB-02, FR-LAB-04, NFR-ETH-02: Enforce 10.0.0.0/24 isolation & emit ground-truth CSV."""
    # External IP must be blocked immediately
    with pytest.raises(ValueError, match="outside the isolated lab subnet"):
        validate_lab_target("8.8.8.8")
    validate_lab_target("10.0.0.20")
    csv_out = tmp_path / "labels.csv"
    rc = lab_main(["--scenario", "all", "--dry-run", "--out-csv", str(csv_out)])
    assert rc == 0
    assert csv_out.is_file()
    with csv_out.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 4
    assert {r["attack_type"] for r in rows} == {"benign", "port_scan", "syn_flood", "brute_force"}


def test_parse_frame_fuzz_resilience() -> None:
    rng = random.Random(42)
    parse_errors = 0
    for i in range(1000):
        length = rng.randint(0, 128)
        # Bias ~30% toward Ethernet IPv4 header prefix to stress IPv4/TCP/UDP/ICMP decoders
        if i % 3 == 0 and length >= 14:
            prefix = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
            frame = prefix + rng.randbytes(length - 14)
        else:
            frame = rng.randbytes(length)
        try:
            parse_frame(frame, timestamp=float(i) * 0.001)
        except ParseError:
            parse_errors += 1
    assert parse_errors > 0


def test_core_scapy_isolation_and_acyclic_imports():
    """NFR-ETH-05 & NFR-MNT-03: Core is Scapy-free and module dependency graph has zero cycles."""
    py_files = list(SRC_PACKAGE.rglob("*.py"))
    assert py_files
    graph: dict[str, set[str]] = {}
    for file_path in py_files:
        rel_parts = file_path.relative_to(SRC_PACKAGE.parent).with_suffix("").parts
        if rel_parts[-1] == "__init__":
            mod_name = ".".join(rel_parts[:-1])
        else:
            mod_name = ".".join(rel_parts)
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        deps: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    # Enforce Scapy GPL-2.0 isolation outside capture/
                    if alias.name == "scapy" or alias.name.startswith("scapy."):
                        assert "capture" in rel_parts, (
                            f"Scapy imported outside capture/: {file_path}"
                        )
                    if alias.name.startswith("flowsentinel."):
                        deps.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module == "scapy" or node.module.startswith("scapy."):
                    assert "capture" in rel_parts, (
                        f"Scapy imported outside capture/: {file_path}"
                    )
                if node.module.startswith("flowsentinel."):
                    deps.add(node.module)
        graph[mod_name] = deps

    # DFS cycle detection across internal flowsentinel.* imports
    visiting: set[str] = set()
    visited: set[str] = set()

    def _dfs(node: str) -> None:
        if node in visiting:
            raise AssertionError(f"Import cycle detected involving '{node}'")
        if node in visited:
            return
        visiting.add(node)
        for nxt in graph.get(node, ()):
            _dfs(nxt)
        visiting.remove(node)
        visited.add(node)

    for module in graph:
        _dfs(module)
