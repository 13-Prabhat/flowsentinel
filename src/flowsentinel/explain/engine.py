from __future__ import annotations

import math
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from flowsentinel.detectors.base import Alert
from flowsentinel.detectors.ml.model import SafeModelArtifact
from flowsentinel.explain.templates import generate_shap_reasons
from flowsentinel.features.flow import FlowFeatures
from flowsentinel.features.schema import FLOW_FEATURE_NAMES


@dataclass(frozen=True, slots=True)
class FeatureContribution:
    """Computed feature contribution (SHAP value or baseline ablation)."""

    feature_name: str
    shap_value: float
    feature_value: float | None = None


class ExplainerEngine:
    """Computes plain-language explanations with bounded latency (FR-EXP-01..05).

    Supports:
      - Optional `shap.TreeExplainer` when the `shap` package is installed.
      - Fast pure-Python baseline leave-one-out SHAP approximation for any model.
      - Strict `max_latency_ms` (default 500 ms per FR-EXP-05) guard.
    """

    def __init__(
        self,
        baseline_vector: Sequence[float] | None = None,
        top_k: int = 5,
        max_latency_ms: float = 500.0,
    ) -> None:
        self.top_k = max(1, int(top_k))
        self.max_latency_ms = float(max_latency_ms)
        if baseline_vector is not None:
            self.baseline = [float(v) for v in baseline_vector]
        else:
            self.baseline = [0.0] * len(FLOW_FEATURE_NAMES)
        self.last_elapsed_ms: float = 0.0

    def _to_vector(self, features: FlowFeatures | dict[str, Any] | Sequence[float]) -> list[float]:
        if isinstance(features, FlowFeatures):
            return features.to_feature_vector()
        if isinstance(features, dict):
            return [float(features.get(name, 0.0)) for name in FLOW_FEATURE_NAMES]
        return [float(x) for x in features]

    def compute_contributions(
        self,
        model: Any,
        features: FlowFeatures | dict[str, Any] | Sequence[float],
    ) -> list[FeatureContribution]:
        """Compute per-feature attributions within `max_latency_ms` budget (FR-EXP-03, FR-EXP-05).

        Tries `shap.TreeExplainer` if `shap` is available for tree models; falls back cleanly
        to deterministic baseline-ablation Shapley approximation bounded by the latency budget.
        """
        start = time.perf_counter()
        vector = self._to_vector(features)
        target_model = model.model if isinstance(model, SafeModelArtifact) else model

        try:
            import shap

            explainer = shap.TreeExplainer(target_model)
            shap_vals = explainer.shap_values([vector])
            if isinstance(shap_vals, list):
                vals = shap_vals[-1][0]
            else:
                vals = shap_vals[0]
            contributions = [
                FeatureContribution(name, float(s_val), float(f_val))
                for name, s_val, f_val in zip(FLOW_FEATURE_NAMES, vals, vector, strict=False)
            ]
            self.last_elapsed_ms = (time.perf_counter() - start) * 1000.0
            return contributions
        except Exception:
            pass

        scorer = (
            model if isinstance(model, SafeModelArtifact) else _ModelScorerAdapter(target_model)
        )
        full_score = scorer.predict_score(vector)
        deadline = start + (self.max_latency_ms / 1000.0)

        contributions = []
        for idx, name in enumerate(FLOW_FEATURE_NAMES):
            if time.perf_counter() >= deadline:
                diff = vector[idx] - self.baseline[idx]
                est = math.copysign(min(0.25, math.log1p(abs(diff)) * 0.03), diff) if diff else 0.0
                contributions.append(FeatureContribution(name, est, vector[idx]))
                continue

            if vector[idx] == self.baseline[idx]:
                contributions.append(FeatureContribution(name, 0.0, vector[idx]))
                continue

            masked = list(vector)
            masked[idx] = self.baseline[idx]
            masked_score = scorer.predict_score(masked)
            delta = full_score - masked_score
            contributions.append(FeatureContribution(name, float(delta), vector[idx]))

        self.last_elapsed_ms = (time.perf_counter() - start) * 1000.0
        return contributions

    def explain_ml_prediction(
        self,
        model: Any,
        features: FlowFeatures | dict[str, Any] | Sequence[float],
    ) -> list[str]:
        """Compute plain-language top-k reasons for an ML detection (FR-EXP-01, FR-EXP-03)."""
        contributions = self.compute_contributions(model, features)
        non_zero = [
            (c.feature_name, c.shap_value, c.feature_value)
            for c in contributions
            if abs(c.shap_value) > 1e-6
        ]
        if not non_zero:
            vector = self._to_vector(features)
            fallback = [
                (name, min(0.5, math.log1p(abs(val)) * 0.05), val)
                for name, val in zip(FLOW_FEATURE_NAMES, vector, strict=False)
                if val > 0.0
            ]
            return generate_shap_reasons(fallback, max_reasons=self.top_k)

        return generate_shap_reasons(non_zero, max_reasons=self.top_k)

    def ensure_alert_explained(
        self,
        alert: Alert,
        model: Any = None,
        features: FlowFeatures | dict[str, Any] | Sequence[float] | None = None,
    ) -> Alert:
        """Guarantee that any alert contains at least one human-readable reason (FR-EXP-01)."""
        if alert.reasons:
            return alert

        if model is not None and features is not None:
            alert.reasons = self.explain_ml_prediction(model, features)
        else:
            alert.reasons = [
                f"Suspicious {alert.type} activity detected from {alert.src_ip} "
                f"toward {alert.dst_ip}."
            ]
        return alert


class _ModelScorerAdapter:
    """Normalize raw scikit-learn / pure-Python model objects to a [0, 1] scalar score."""

    def __init__(self, model: Any) -> None:
        self.model = model

    def predict_score(self, vector: Sequence[float]) -> float:
        row = list(vector)
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba([row])
            return float(probs[0][1]) if len(probs[0]) > 1 else float(probs[0][0])
        if hasattr(self.model, "anomaly_score"):
            return float(self.model.anomaly_score(row))
        if hasattr(self.model, "score_samples"):
            return max(0.0, min(1.0, float(-self.model.score_samples([row])[0])))
        if callable(self.model):
            return max(0.0, min(1.0, float(self.model(row))))
        return 0.0
