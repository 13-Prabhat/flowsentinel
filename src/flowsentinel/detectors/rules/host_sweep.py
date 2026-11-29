from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final

from flowsentinel.detectors.base import Alert, BaseDetector

if TYPE_CHECKING:
    from flowsentinel.features.window import HostWindowFeatures

DEFAULT_MIN_UNIQUE_HOSTS: Final[int] = 20
DEFAULT_WINDOW_S: Final[float] = 10.0


class HostSweepDetector(BaseDetector):
    """Detects lateral movement and horizontal host sweeps (FR-DET-04).

    Fires an alert when a single source host contacts >= min_unique_hosts
    (default 20) distinct destination IP addresses within window_s (default 10s).
    """

    def __init__(
        self,
        min_unique_hosts: int = DEFAULT_MIN_UNIQUE_HOSTS,
        window_s: float = DEFAULT_WINDOW_S,
        severity: str = "medium",
        enabled: bool = True,
    ) -> None:
        super().__init__(name="host_sweep", enabled=enabled)
        self.validate_range("min_unique_hosts", min_unique_hosts, 1, 100_000)
        self.validate_range("window_s", window_s, 1.0, 3600.0)

        self.min_unique_hosts = int(min_unique_hosts)
        self.window_s = float(window_s)
        self.severity = severity

    def evaluate(
        self,
        features: HostWindowFeatures,
        target_ip: str = "multiple",
        *args: Any,
        **kwargs: Any,
    ) -> list[Alert]:
        """Evaluate host window features for host-sweep lateral exploration."""
        if not self.enabled:
            return []

        if features.h_unique_dst_hosts >= self.min_unique_hosts:
            reasons = [
                f"unique destination hosts = {features.h_unique_dst_hosts} "
                f"(threshold >= {self.min_unique_hosts}) in {int(self.window_s)} s",
            ]
            if features.h_syn_only_ratio > 0.0:
                reasons.append(f"SYN-only ratio = {features.h_syn_only_ratio:.2f}")

            alert = Alert(
                type="host_sweep",
                severity=self.severity,
                detector="rule",
                src_ip=features.src_ip,
                dst_ip=target_ip,
                protocol="tcp",
                reasons=reasons,
            )
            return [alert]

        return []
