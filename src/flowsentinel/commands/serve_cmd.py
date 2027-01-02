"""CLI handler for `flowsentinel serve` (REST API and offline Web Dashboard).

Reference: FlowSentinel SRS v1.0 Section 5.9 (FR-CLI-04),
Section 5.10 (FR-API-01..06), and Section 8.4 (NFR-SEC-03).
"""

from __future__ import annotations

import signal
import sys
import threading
from pathlib import Path
from typing import Any

from flowsentinel.alerts.store import AlertStore
from flowsentinel.api.auth import ApiSecurityConfigError
from flowsentinel.api.server import FlowSentinelAPIServer
from flowsentinel.config import load_config


def run_serve(
    host: str | None = None,
    port: int | None = None,
    allow_remote: bool = False,
    token: str | None = None,
    config_file: str | Path | None = None,
    run_once: bool = False,
) -> int:
    """Start REST API and Dashboard server against SQLite alert store (FR-CLI-04)."""
    try:
        cfg = load_config(config_file=config_file)
    except Exception as exc:
        sys.stderr.write(f"Configuration error: {exc}\n")
        return 1

    bind_host = host or cfg.get("api.host", "127.0.0.1")
    bind_port = port if port is not None else int(cfg.get("api.port", 8000))
    api_token = token if token is not None else cfg.get("api.token")
    db_path = cfg.get("alerts.database", "flowsentinel.db")
    retention_days = int(cfg.get("alerts.retention_days", 30))

    store = AlertStore(db_path=db_path, auto_purge_days=retention_days)
    try:
        server = FlowSentinelAPIServer(
            alert_store=store,
            host=bind_host,
            port=bind_port,
            allow_remote=allow_remote,
            token=api_token,
        )
    except ApiSecurityConfigError as exc:
        store.close()
        sys.stderr.write(f"Security policy error: {exc}\n")
        return 1
    except OSError as exc:
        store.close()
        sys.stderr.write(f"Failed to bind {bind_host}:{bind_port}: {exc}\n")
        return 1

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: Any) -> None:
        stop_event.set()

    prev_sigint = signal.getsignal(signal.SIGINT)
    try:
        signal.signal(signal.SIGINT, _stop)
        server.start()
        print(f"FlowSentinel API & Dashboard listening on http://{bind_host}:{server.bound_port}")
        if not run_once:
            while not stop_event.is_set():
                stop_event.wait(timeout=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        server.stop()
        store.close()
    return 0
