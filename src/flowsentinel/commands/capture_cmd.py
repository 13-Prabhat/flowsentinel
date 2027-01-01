"""Live capture CLI handler (`flowsentinel capture --iface`).

Reference: FlowSentinel SRS v1.0 Section 5.1 (FR-CAP-05..07),
Section 5.9 (FR-CLI-02), and Section 8.2 (NFR-REL-02).
"""

from __future__ import annotations

import json
import signal
import sys
import threading
from pathlib import Path
from typing import Any

from flowsentinel.alerts.store import AlertStore
from flowsentinel.capture.live import LiveCaptureEngine, list_interfaces
from flowsentinel.config import load_config
from flowsentinel.pipeline import DetectionPipeline


def run_capture(
    interface: str | None = None,
    bpf_filter: str | None = None,
    config_file: str | Path | None = None,
    output_format: str = "table",
    list_ifaces: bool = False,
    duration_s: float | None = None,
) -> int:
    """Execute live capture detection with clean Ctrl+C / SIGINT shutdown (FR-CLI-02)."""
    if list_ifaces:
        try:
            ifaces = list_interfaces()
        except ImportError as exc:
            sys.stderr.write(f"Error listing capture interfaces: {exc}\n")
            return 1
        if output_format == "json":
            print(json.dumps([{"name": i.name} for i in ifaces], indent=2))
        else:
            print("Available capture interfaces:")
            for i in ifaces:
                print(f"  - {i.name}")
        return 0

    try:
        cfg = load_config(config_file=config_file)
    except Exception as exc:
        sys.stderr.write(f"Configuration error: {exc}\n")
        return 1

    active_iface = interface or cfg.get("capture.interface")
    if not active_iface:
        sys.stderr.write(
            "Error: no capture interface specified. Pass --iface <name> or set "
            "capture.interface in config.\n"
        )
        return 2

    active_filter = bpf_filter if bpf_filter is not None else cfg.get("capture.bpf_filter", "ip")
    db_path = cfg.get("alerts.database", "flowsentinel.db")
    retention_days = int(cfg.get("alerts.retention_days", 30))

    store = AlertStore(db_path=db_path, auto_purge_days=retention_days)
    pipeline = DetectionPipeline(config=cfg.raw, alert_store=store)
    stop_signal = threading.Event()

    engine = LiveCaptureEngine(
        interface=active_iface,
        bpf_filter=active_filter,
        metrics=pipeline.metrics,
        on_packet=pipeline.process_packet,
    )

    def _handle_sigint(_signum: int, _frame: Any) -> None:
        stop_signal.set()

    prev_sigint = signal.getsignal(signal.SIGINT)
    try:
        signal.signal(signal.SIGINT, _handle_sigint)
        engine.start()
        if duration_s is not None:
            stop_signal.wait(timeout=max(0.0, float(duration_s)))
        else:
            while not stop_signal.is_set():
                stop_signal.wait(timeout=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        # Flush queued packets & open flows cleanly within <= 5s (NFR-REL-02)
        engine.stop(timeout_s=3.0)
        pipeline.flush()
        stats = pipeline.metrics.get_stats()
        store.close()

    if output_format == "json":
        print(json.dumps({"interface": active_iface, **stats}, indent=2))
    else:
        print(f"Live capture stopped on {active_iface}.")
        print(f"Packets read: {stats['packets_read']} | Dropped: {stats['packets_dropped']}")
        total_alerts = sum(stats["alerts_by_type"].values())
        print(f"Parse errors: {stats['parse_errors']} | Alerts: {total_alerts}")
    return 0
