"""Hybrid detection engine combining rule detectors and machine learning scoring.

Reference: FlowSentinel SRS v1.0 Section 5.5 (FR-DET-07), Section 5.6 (FR-ML-08, FR-ML-09,
FR-ML-10), Section 5.7 (FR-EXP-01, FR-EXP-03), Section 5.8 (FR-ALR-01, FR-ALR-02),
and Appendix C (Sample Payloads).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Final

from flowsentinel.detectors.base import Alert, BaseDetector
from flowsentinel.detectors.ml.model import SafeModelArtifact
from flowsentinel.explain.templates import generate_shap_reasons
from flowsentinel.features.flow import FlowFeatures, extract_flow_features
from flowsentinel.features.schema import FLOW_FEATURE_NAMES
from flowsentinel.features.window import HostWindowFeatures
from flowsentinel.flows.record import FlowRecord

SEVERITY_LEVELS: Final[dict[str, int]] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def score_to_severity(score: float) -> str:
    """Map ML continuous probability score to categorical severity level (FR-ALR-02)."""
    if score >= 0.95:
        return "critical"
    if score >= 0.85:
        return "high"
    if score >= 0.70:
        return "medium"
    return "low"


def combine_severities(sev_a: str, sev_b: str) -> str:
    """Return highest severity between two alert severity levels."""
    rank_a = SEVERITY_LEVELS.get(sev_a.lower(), 1)
    rank_b = SEVERITY_LEVELS.get(sev_b.lower(), 1)
    return sev_a if rank_a >= rank_b else sev_b


class HybridDetector(BaseDetector):
    """Ensemble detector evaluating rule-based patterns and ML anomaly models (FR-ML-09).

    Triggers an intrusion alert when:
      1. Any configured rule detector fires, OR
      2. The ML model anomaly score exceeds the detection threshold.

    When both fire simultaneously, the alert attributes detector='hybrid', merges
    human-readable reasons, and selects the highest severity tier.
    """

    def __init__(
        self,
        rule_detectors: Sequence[BaseDetector] | None = None,
        model_artifact: SafeModelArtifact | None = None,
        ml_enabled: bool = False,
        threshold: float | None = None,
        explain_top_k: int = 5,
        enabled: bool = True,
    ) -> None:
        super().__init__(name="hybrid", enabled=enabled)
        self.rule_detectors: list[BaseDetector] = list(rule_detectors or [])
        self.model_artifact = model_artifact
        self.ml_enabled = bool(ml_enabled)
        self.threshold = threshold
        self.explain_top_k = max(1, int(explain_top_k))

    @property
    def active_threshold(self) -> float:
        """Get operative ML threshold from instance or loaded model metadata (FR-ML-08)."""
        if self.threshold is not None:
            return float(self.threshold)
        if self.model_artifact is not None:
            return float(self.model_artifact.metadata.threshold)
        return 0.80

    def evaluate_flow(
        self,
        flow: FlowRecord,
        window_features: HostWindowFeatures | None = None,
        target_ip: str = "",
    ) -> list[Alert]:
        """Evaluate bidirectional flow against rules and machine learning (FR-ML-09).

        Args:
            flow: Closed or emitted flow record.
            window_features: Host-level sliding window statistics, if available.
            target_ip: Destination IP for alert attribution.

        Returns:
            List of generated intrusion alerts.
        """
        if not self.enabled:
            return []

        # 1. Evaluate Rule Detectors
        rule_alerts: list[Alert] = []
        if window_features is not None:
            for detector in self.rule_detectors:
                if detector.enabled:
                    rule_alerts.extend(detector.evaluate(window_features, target_ip=target_ip))

        # 2. Evaluate Machine Learning Model (if enabled)
        ml_alert_candidate: Alert | None = None
        ml_score: float = 0.0
        ml_reasons: list[str] = []

        if self.ml_enabled and self.model_artifact is not None:
            flow_features: FlowFeatures = extract_flow_features(flow)
            ml_score = self.model_artifact.predict_score(flow_features)

            if ml_score >= self.active_threshold:
                # Approximate top-k feature contributions for explanation (FR-EXP-03)
                feat_dict = flow_features.to_dict()
                deviations: list[tuple[str, float, float | None]] = []
                for name in FLOW_FEATURE_NAMES:
                    val = float(feat_dict.get(name, 0.0))
                    if name in ("f_pps", "f_syn", "f_len_mean", "f_payload_pkts", "f_iat_max"):
                        mag = min(0.5, val / 100.0) if val > 0 else -0.05
                        deviations.append((name, mag, val))

                ml_reasons = generate_shap_reasons(deviations, max_reasons=self.explain_top_k)
                ml_severity = score_to_severity(ml_score)

                dst_ip = target_ip or flow.key.endpoint_b[0]
                dst_port = flow.key.endpoint_b[1]
                proto = "tcp" if flow.key.protocol == 6 else "udp"

                ml_alert_candidate = Alert(
                    type="ml_attack",
                    severity=ml_severity,
                    detector="ml",
                    score=round(ml_score, 4),
                    src_ip=flow.initiator[0],
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    protocol=proto,
                    flow_id=flow.flow_id,
                    reasons=ml_reasons,
                    model_version=self.model_artifact.metadata.model_id,
                )

        # 3. Source Attribution & Ensemble Merging (FR-ML-09, FR-ALR-01)
        final_alerts: list[Alert] = []

        if rule_alerts and ml_alert_candidate is not None:
            for rule_alert in rule_alerts:
                combined_sev = combine_severities(rule_alert.severity, ml_alert_candidate.severity)
                merged_reasons = list(rule_alert.reasons) + [
                    f"[ML Attribution] {r}" for r in ml_reasons
                ]

                hybrid_alert = Alert(
                    type=rule_alert.type,
                    severity=combined_sev,
                    detector="hybrid",
                    score=round(ml_score, 4),
                    src_ip=rule_alert.src_ip,
                    dst_ip=rule_alert.dst_ip,
                    dst_port=rule_alert.dst_port or ml_alert_candidate.dst_port,
                    protocol=rule_alert.protocol,
                    flow_id=flow.flow_id,
                    reasons=merged_reasons,
                    suppressed_count=rule_alert.suppressed_count,
                    model_version=self.model_artifact.metadata.model_id
                    if self.model_artifact
                    else None,
                )
                final_alerts.append(hybrid_alert)
        elif rule_alerts:
            final_alerts.extend(rule_alerts)
        elif ml_alert_candidate is not None:
            final_alerts.append(ml_alert_candidate)

        return final_alerts

    def evaluate(self, *args: Any, **kwargs: Any) -> list[Alert]:
        """Dispatch evaluation based on provided arguments (FR-DET-07)."""
        if not self.enabled:
            return []

        if args and isinstance(args[0], FlowRecord):
            flow = args[0]
            window_feats = (
                args[1] if len(args) > 1 and isinstance(args[1], HostWindowFeatures) else None
            )
            return self.evaluate_flow(flow, window_features=window_feats, **kwargs)

        if args and isinstance(args[0], HostWindowFeatures):
            results: list[Alert] = []
            for detector in self.rule_detectors:
                if detector.enabled:
                    results.extend(detector.evaluate(args[0], **kwargs))
            return results

        return []
