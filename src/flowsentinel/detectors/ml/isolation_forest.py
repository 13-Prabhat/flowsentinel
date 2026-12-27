from __future__ import annotations

import math
import random
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

from flowsentinel.detectors.base import Alert, BaseDetector
from flowsentinel.detectors.ml.model import ModelMetadata
from flowsentinel.explain.templates import generate_shap_reasons
from flowsentinel.features.flow import FlowFeatures, extract_flow_features
from flowsentinel.features.schema import FEATURE_SCHEMA_VERSION, FLOW_FEATURE_NAMES
from flowsentinel.flows.record import FlowRecord

EULER_MASCHERONI: Final[float] = 0.5772156649
DEFAULT_MAX_SAMPLES: Final[int] = 256
DEFAULT_N_ESTIMATORS: Final[int] = 100


def average_path_length_c(n: int) -> float:
    """Compute average path length of unsuccessful search in a BST (Appendix A.4).

    Formula:
        c(n) = 2 * H(n - 1) - 2 * (n - 1) / n, where H(i) = ln(i) + 0.5772156649.
    For n = 256, returns ~10.245.
    """
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    harmonic = math.log(n - 1) + EULER_MASCHERONI
    return 2.0 * harmonic - (2.0 * (n - 1) / n)


@dataclass(slots=True)
class _IsolationNode:
    """Internal binary split or external leaf node in an Isolation Tree."""

    size: int
    split_attr: int | None = None
    split_val: float | None = None
    left: _IsolationNode | None = None
    right: _IsolationNode | None = None


def _build_itree(
    samples: list[list[float]],
    depth: int,
    height_limit: int,
    rng: random.Random,
) -> _IsolationNode:
    """Recursively construct an Isolation Tree using random feature splits."""
    n_samples = len(samples)
    if depth >= height_limit or n_samples <= 1:
        return _IsolationNode(size=n_samples)

    n_features = len(samples[0])
    candidates = list(range(n_features))
    rng.shuffle(candidates)

    for attr in candidates:
        col = [row[attr] for row in samples]
        min_v = min(col)
        max_v = max(col)
        if max_v > min_v:
            split_val = rng.uniform(min_v, max_v)
            left_samples = [row for row in samples if row[attr] < split_val]
            right_samples = [row for row in samples if row[attr] >= split_val]
            if not left_samples or not right_samples:
                continue
            return _IsolationNode(
                size=n_samples,
                split_attr=attr,
                split_val=split_val,
                left=_build_itree(left_samples, depth + 1, height_limit, rng),
                right=_build_itree(right_samples, depth + 1, height_limit, rng),
            )

    return _IsolationNode(size=n_samples)


def _path_length(point: Sequence[float], node: _IsolationNode, current_depth: int) -> float:
    """Compute isolation path length h(x) for a single sample."""
    if node.split_attr is None or node.split_val is None or node.left is None or node.right is None:
        return float(current_depth) + average_path_length_c(node.size)

    if point[node.split_attr] < node.split_val:
        return _path_length(point, node.left, current_depth + 1)
    return _path_length(point, node.right, current_depth + 1)


def _extract_feature_matrix(data: Sequence[Any]) -> list[list[float]]:
    """Convert sequence of FlowFeatures, dicts, or numeric rows into numeric vectors (FR-ML-10)."""
    matrix: list[list[float]] = []
    for item in data:
        if isinstance(item, (bytes, bytearray, memoryview)):
            raise TypeError(
                "Zero-payload policy violation: Isolation Forest trains and scores strictly on "
                "flow features, never payload bytes (FR-ML-10)."
            )
        if hasattr(item, "payload_len") and hasattr(item, "tcp_flags"):
            raise TypeError(
                "Zero-payload policy violation: Isolation Forest accepts FlowFeatures, not "
                "Packet objects (FR-ML-10)."
            )

        if hasattr(item, "to_dict"):
            d = item.to_dict()
            matrix.append([float(d.get(name, 0.0)) for name in FLOW_FEATURE_NAMES])
        elif isinstance(item, dict):
            matrix.append([float(item.get(name, 0.0)) for name in FLOW_FEATURE_NAMES])
        elif isinstance(item, Sequence):
            matrix.append([float(v) for v in item])
        else:
            raise TypeError(f"Unsupported feature sample type: {type(item).__name__}")
    return matrix


class IsolationForestModel:
    """Pure-Python reproducible Isolation Forest implementing SRS Appendix A.4.

    Compatible with `SafeModelArtifact` (`predict_proba` / `score_samples`).
    """

    def __init__(
        self,
        n_estimators: int = DEFAULT_N_ESTIMATORS,
        max_samples: int = DEFAULT_MAX_SAMPLES,
        seed: int = 42,
        threshold: float = 0.65,
    ) -> None:
        if n_estimators < 1:
            raise ValueError("n_estimators must be >= 1")
        if max_samples < 2:
            raise ValueError("max_samples must be >= 2")

        self.n_estimators = int(n_estimators)
        self.max_samples = int(max_samples)
        self.seed = int(seed)
        self.threshold = float(threshold)

        self._trees: list[_IsolationNode] = []
        self._sample_size: int = self.max_samples
        self._n_features: int = len(FLOW_FEATURE_NAMES)
        self._is_fitted: bool = False

    def fit(self, data: Sequence[Any]) -> IsolationForestModel:
        """Fit Isolation Forest on benign training flows (FR-ML-01, FR-ML-03)."""
        matrix = _extract_feature_matrix(data)
        if not matrix:
            raise ValueError("Training data cannot be empty.")

        self._n_features = len(matrix[0])
        self._sample_size = min(self.max_samples, len(matrix))
        height_limit = max(1, math.ceil(math.log2(self._sample_size)))

        rng = random.Random(self.seed)
        self._trees = []
        for _ in range(self.n_estimators):
            if len(matrix) > self._sample_size:
                subsample = rng.sample(matrix, self._sample_size)
            else:
                subsample = list(matrix)
            tree = _build_itree(subsample, depth=0, height_limit=height_limit, rng=rng)
            self._trees.append(tree)

        self._is_fitted = True
        return self

    def anomaly_score(self, point: Sequence[float]) -> float:
        """Compute s(x) = 2^(-E[h(x)] / c(n)) in [0.0, 1.0] (Appendix A.4)."""
        if not self._is_fitted or not self._trees:
            raise RuntimeError("IsolationForestModel must be fitted before scoring.")

        c_n = average_path_length_c(self._sample_size)
        if c_n <= 0.0:
            return 0.5

        avg_depth = sum(_path_length(point, tree, 0) for tree in self._trees) / len(self._trees)
        score = math.pow(2.0, -avg_depth / c_n)
        return max(0.0, min(1.0, float(score)))

    def score_samples(self, data: Sequence[Any]) -> list[float]:
        """Return negative anomaly scores (sklearn-compatible sign convention)."""
        matrix = _extract_feature_matrix(data)
        return [-self.anomaly_score(row) for row in matrix]

    def predict_proba(self, data: Sequence[Any]) -> list[list[float]]:
        """Return [normal_prob, anomaly_score] pairs in [0, 1] for SafeModelArtifact."""
        matrix = _extract_feature_matrix(data)
        results: list[list[float]] = []
        for row in matrix:
            s = self.anomaly_score(row)
            results.append([1.0 - s, s])
        return results

    def tune_threshold(
        self,
        benign_validation_data: Sequence[Any],
        target_fpr: float = 0.001,
    ) -> float:
        """Tune threshold on benign validation flows to achieve target FPR (FR-ML-08).

        Sets threshold just above the (1 - target_fpr) quantile of benign anomaly scores.
        """
        if not (0.0 < target_fpr < 1.0):
            raise ValueError(f"target_fpr must be in (0, 1); got {target_fpr}")

        matrix = _extract_feature_matrix(benign_validation_data)
        if not matrix:
            raise ValueError("Validation data cannot be empty.")

        scores = sorted(self.anomaly_score(row) for row in matrix)
        n = len(scores)
        idx = min(n - 1, max(0, int(math.ceil((1.0 - target_fpr) * n)) - 1))
        tuned = min(1.0, scores[idx] + 1e-6)
        self.threshold = float(tuned)
        return self.threshold

    def build_metadata(
        self,
        model_id: str = "iforest_v1",
        training_data_sha256: str = "",
        metrics: dict[str, float] | None = None,
    ) -> ModelMetadata:
        """Generate ModelMetadata sidecar conforming to SRS Section 7.5."""
        return ModelMetadata(
            model_id=model_id,
            algorithm="IsolationForest",
            seed=self.seed,
            feature_schema_version=FEATURE_SCHEMA_VERSION,
            training_data_sha256=training_data_sha256,
            library_versions={"flowsentinel_pure_python": "1.0"},
            imbalance_method="unsupervised_benign_only",
            threshold=self.threshold,
            metrics=dict(metrics or {}),
        )


class IsolationForestDetector(BaseDetector):
    """Pluggable unsupervised detector evaluating flows via Isolation Forest (FR-ML-01)."""

    def __init__(
        self,
        model: IsolationForestModel,
        model_version: str = "iforest_v1",
        threshold: float | None = None,
        explain_top_k: int = 5,
        enabled: bool = True,
    ) -> None:
        super().__init__(name="isolation_forest", enabled=enabled)
        self.model = model
        self.model_version = model_version
        self.threshold = model.threshold if threshold is None else float(threshold)
        self.validate_range("threshold", self.threshold, 0.0, 1.0)
        self.explain_top_k = max(1, int(explain_top_k))

    def evaluate(
        self,
        target: FlowRecord | FlowFeatures,
        target_ip: str = "",
        *args: Any,
        **kwargs: Any,
    ) -> list[Alert]:
        """Score a flow record or FlowFeatures and emit ml_anomaly alert if anomalous."""
        if not self.enabled:
            return []

        if isinstance(target, FlowRecord):
            features = extract_flow_features(target)
        elif isinstance(target, FlowFeatures):
            features = target
        else:
            raise TypeError(
                "Zero-payload policy violation: IsolationForestDetector expects FlowRecord "
                "or FlowFeatures (FR-ML-10)."
            )

        vector = features.to_feature_vector()
        score = self.model.anomaly_score(vector)
        if score < self.threshold:
            return []

        feat_dict = features.to_dict()
        contributions: list[tuple[str, float, float | None]] = []
        for name in FLOW_FEATURE_NAMES:
            val = float(feat_dict.get(name, 0.0))
            if val > 0.0:
                mag = min(0.5, math.log1p(val) * 0.05)
                contributions.append((name, mag, val))

        reasons = generate_shap_reasons(contributions, max_reasons=self.explain_top_k)
        severity = "high" if score >= 0.85 else ("medium" if score >= 0.70 else "low")
        proto = "tcp" if features.protocol == 6 else ("udp" if features.protocol == 17 else "icmp")

        return [
            Alert(
                type="ml_anomaly",
                severity=severity,
                detector="ml",
                score=round(score, 4),
                src_ip=features.src_ip,
                dst_ip=target_ip or features.dst_ip,
                dst_port=features.dst_port,
                protocol=proto,
                flow_id=features.flow_id,
                reasons=reasons,
                model_version=self.model_version,
            )
        ]
