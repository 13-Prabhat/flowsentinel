from __future__ import annotations

import threading
from collections import Counter
from dataclasses import dataclass, field
from typing import Any


@dataclass
class MetricsCollector:
    """Thread-safe metric counters for packet, flow, and alert telemetry (FR-MON-01)."""

    packets_read: int = 0
    packets_dropped: int = 0
    parse_errors: int = 0
    active_flows: int = 0
    evictions: int = 0
    alerts_by_type: Counter[str] = field(default_factory=Counter)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def inc_packets_read(self, count: int = 1) -> None:
        """Increment packets read from pcap or network interface."""
        with self._lock:
            self.packets_read += count

    def inc_packets_dropped(self, count: int = 1) -> None:
        """Increment packets dropped due to queue congestion (NFR-SCL-01)."""
        with self._lock:
            self.packets_dropped += count

    def inc_parse_errors(self, count: int = 1) -> None:
        """Increment malformed or unparseable IPv4 frames encountered."""
        with self._lock:
            self.parse_errors += count

    def set_active_flows(self, count: int) -> None:
        """Update current active flow count from flow table."""
        with self._lock:
            self.active_flows = count

    def inc_evictions(self, count: int = 1) -> None:
        """Increment flow table LRU memory bounds evictions."""
        with self._lock:
            self.evictions += count

    def record_alert(self, alert_type: str, count: int = 1) -> None:
        """Record an alert occurrence categorized by attack type."""
        with self._lock:
            self.alerts_by_type[alert_type] += count

    def get_stats(self) -> dict[str, Any]:
        """Return snapshot dictionary matching GET /stats specification (FR-MON-01, Section 6.4)."""
        with self._lock:
            return {
                "packets_read": self.packets_read,
                "packets_dropped": self.packets_dropped,
                "parse_errors": self.parse_errors,
                "active_flows": self.active_flows,
                "evictions": self.evictions,
                "alerts_by_type": dict(self.alerts_by_type),
            }

    def reset(self) -> None:
        """Reset all counters to zero."""
        with self._lock:
            self.packets_read = 0
            self.packets_dropped = 0
            self.parse_errors = 0
            self.active_flows = 0
            self.evictions = 0
            self.alerts_by_type.clear()


# Default global metrics instance
default_metrics = MetricsCollector()
