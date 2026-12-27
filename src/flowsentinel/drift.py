from __future__ import annotations

import logging
import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final

logger = logging.getLogger(__name__)

PSI_STABLE_MAX: Final[float] = 0.10
PSI_MODERATE_MAX: Final[float] = 0.25
DEFAULT_WINDOW_SECONDS: Final[float] = 600.0  # 10 minutes per FR-MON-02
EPSILON: Final[float] = 1e-6


@dataclass(frozen=True, slots=True)
class FeatureDriftResult:
    """PSI drift assessment for an individual feature."""

    feature_name: str
    psi: float
    status: str  # "stable", "moderate", "significant"
    warn: bool


@dataclass(frozen=True, slots=True)
class DriftReport:
    """Window-level PSI drift summary across monitored features (FR-MON-02)."""

    window_start_ts: float
    window_end_ts: float
    sample_count: int
    feature_results: tuple[FeatureDriftResult, ...]
    max_psi: float
    warning_triggered: bool


def classify_psi(psi: float) -> tuple[str, bool]:
    """Classify PSI magnitude per SRS Appendix A.7.

    Rules of thumb:
      - PSI < 0.10: stable (no warning)
      - 0.10 <= PSI <= 0.25: moderate shift (no critical warning)
      - PSI > 0.25: significant shift (warn per FR-MON-02)
    """
    if psi > PSI_MODERATE_MAX:
        return ("significant", True)
    if psi >= PSI_STABLE_MAX:
        return ("moderate", False)
    return ("stable", False)


def compute_psi_from_proportions(
    expected_bins: Sequence[float],
    actual_bins: Sequence[float],
    eps: float = EPSILON,
) -> float:
    """Compute PSI from aligned probability/proportion histograms (Appendix A.7).

    Formula:
        PSI = sum((actual_i - expected_i) * ln(actual_i / expected_i))
    """
    if len(expected_bins) != len(actual_bins):
        raise ValueError("expected_bins and actual_bins must have equal length.")
    if not expected_bins:
        return 0.0

    exp_sum = sum(expected_bins)
    act_sum = sum(actual_bins)
    if exp_sum <= 0.0 or act_sum <= 0.0:
        return 0.0

    psi = 0.0
    for e_raw, a_raw in zip(expected_bins, actual_bins, strict=True):
        e_p = max(eps, float(e_raw) / exp_sum)
        a_p = max(eps, float(a_raw) / act_sum)
        psi += (a_p - e_p) * math.log(a_p / e_p)

    return max(0.0, float(psi))


def compute_quantile_edges(values: Sequence[float], n_bins: int = 10) -> list[float]:
    """Compute quantile bin edges (-inf ... +inf) from baseline training observations."""
    if not values or n_bins < 2:
        return [float("-inf"), float("inf")]

    sorted_vals = sorted(float(v) for v in values)
    edges: list[float] = [float("-inf")]
    n = len(sorted_vals)
    for b in range(1, n_bins):
        idx = min(n - 1, max(0, int((b / n_bins) * n)))
        edge = sorted_vals[idx]
        if edge > edges[-1]:
            edges.append(edge)
    edges.append(float("inf"))
    return edges


def histogram_counts(values: Sequence[float], edges: Sequence[float]) -> list[int]:
    """Bin numeric observations against precomputed sorted interval edges."""
    n_bins = max(1, len(edges) - 1)
    counts = [0] * n_bins
    for val in values:
        x = float(val)
        placed = False
        for i in range(n_bins):
            low = edges[i]
            high = edges[i + 1]
            if i == n_bins - 1:
                if x >= low:
                    counts[i] += 1
                    placed = True
                    break
            elif low <= x < high:
                counts[i] += 1
                placed = True
                break
        if not placed:
            counts[-1] += 1
    return counts


@dataclass
class _FeatureBaseline:
    name: str
    edges: list[float]
    expected_proportions: list[float]
    current_counts: list[int] = field(default_factory=list)


class PSIDriftDetector:
    """Monitors feature drift over 10-minute windows using PSI (FR-MON-02, Appendix A.7)."""

    def __init__(
        self,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        n_bins: int = 10,
        psi_warn_threshold: float = PSI_MODERATE_MAX,
    ) -> None:
        if window_seconds <= 0.0:
            raise ValueError("window_seconds must be positive.")
        self.window_seconds = float(window_seconds)
        self.n_bins = max(2, int(n_bins))
        self.psi_warn_threshold = float(psi_warn_threshold)

        self._baselines: dict[str, _FeatureBaseline] = {}
        self._window_start_ts: float | None = None
        self._sample_count: int = 0
        self.reports: list[DriftReport] = []

    def fit_baseline(self, feature_samples: dict[str, Sequence[float]]) -> None:
        """Establish expected bin distributions from training data (FR-MON-02)."""
        self._baselines.clear()
        for feat_name, values in feature_samples.items():
            if not values:
                continue
            edges = compute_quantile_edges(values, n_bins=self.n_bins)
            counts = histogram_counts(values, edges)
            total = sum(counts)
            proportions = [c / total for c in counts]
            self._baselines[feat_name] = _FeatureBaseline(
                name=feat_name,
                edges=edges,
                expected_proportions=proportions,
                current_counts=[0] * len(proportions),
            )

    def set_explicit_baseline(
        self,
        feature_name: str,
        edges: Sequence[float],
        expected_proportions: Sequence[float],
    ) -> None:
        """Register explicit bin edges and expected proportions (useful for validation)."""
        if len(edges) - 1 != len(expected_proportions):
            raise ValueError("Number of bins must equal len(edges) - 1.")
        self._baselines[feature_name] = _FeatureBaseline(
            name=feature_name,
            edges=list(edges),
            expected_proportions=list(expected_proportions),
            current_counts=[0] * len(expected_proportions),
        )

    def _increment_bin(self, baseline: _FeatureBaseline, value: float) -> None:
        edges = baseline.edges
        n_bins = len(baseline.expected_proportions)
        for i in range(n_bins):
            low = edges[i]
            high = edges[i + 1]
            if i == n_bins - 1:
                if value >= low:
                    baseline.current_counts[i] += 1
                    return
            elif low <= value < high:
                baseline.current_counts[i] += 1
                return
        baseline.current_counts[-1] += 1

    def observe(self, features: dict[str, float], timestamp: float) -> DriftReport | None:
        """Record one live flow feature vector and evaluate drift if window elapsed."""
        ts = float(timestamp)
        if self._window_start_ts is None:
            self._window_start_ts = ts

        completed_report: DriftReport | None = None
        if ts - self._window_start_ts >= self.window_seconds and self._sample_count > 0:
            completed_report = self.flush_window(window_end_ts=ts)
            self._window_start_ts = ts

        for name, baseline in self._baselines.items():
            if name in features:
                self._increment_bin(baseline, float(features[name]))
        self._sample_count += 1

        return completed_report

    def flush_window(self, window_end_ts: float | None = None) -> DriftReport:
        """Compute PSI for the active window, emit warnings if PSI > threshold, and reset."""
        start_ts = self._window_start_ts if self._window_start_ts is not None else 0.0
        end_ts = start_ts + self.window_seconds if window_end_ts is None else float(window_end_ts)

        results: list[FeatureDriftResult] = []
        max_psi = 0.0
        any_warn = False

        for name, baseline in self._baselines.items():
            psi = compute_psi_from_proportions(
                baseline.expected_proportions,
                baseline.current_counts,
            )
            status, default_warn = classify_psi(psi)
            warn = default_warn or (psi > self.psi_warn_threshold)
            results.append(FeatureDriftResult(name, psi, status, warn))
            max_psi = max(max_psi, psi)
            if warn:
                any_warn = True
                logger.warning(
                    "Feature drift detected for '%s': PSI=%.3f (> %.2f) — consider retraining.",
                    name,
                    psi,
                    self.psi_warn_threshold,
                )
            baseline.current_counts = [0] * len(baseline.expected_proportions)

        report = DriftReport(
            window_start_ts=start_ts,
            window_end_ts=end_ts,
            sample_count=self._sample_count,
            feature_results=tuple(results),
            max_psi=max_psi,
            warning_triggered=any_warn,
        )
        self.reports.append(report)
        self._sample_count = 0
        return report
