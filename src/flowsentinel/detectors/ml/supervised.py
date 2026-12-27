from __future__ import annotations

import math
import random
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

from flowsentinel.detectors.ml.isolation_forest import _extract_feature_matrix
from flowsentinel.detectors.ml.model import ModelMetadata
from flowsentinel.features.schema import FEATURE_SCHEMA_VERSION, FLOW_FEATURE_NAMES

VALID_IMBALANCE_METHODS: Final[tuple[str, ...]] = (
    "none",
    "class_weight",
    "oversample",
    "undersample",
)


@dataclass(slots=True)
class _DecisionNode:
    """Node in a Gini-impurity CART decision tree."""

    feature_idx: int | None = None
    threshold: float | None = None
    left: _DecisionNode | None = None
    right: _DecisionNode | None = None
    prob_positive: float = 0.0


def _weighted_gini(weights_neg: float, weights_pos: float) -> float:
    total = weights_neg + weights_pos
    if total <= 0.0:
        return 0.0
    p_neg = weights_neg / total
    p_pos = weights_pos / total
    return 1.0 - (p_neg * p_neg + p_pos * p_pos)


def _build_cart_tree(
    X: list[list[float]],
    y: list[int],
    sample_weights: list[float],
    depth: int,
    max_depth: int,
    min_samples_split: int,
    max_features: int,
    rng: random.Random,
) -> _DecisionNode:
    """Recursively build a single randomized CART decision tree."""
    pos_w = sum(w for label, w in zip(y, sample_weights, strict=True) if label == 1)
    neg_w = sum(w for label, w in zip(y, sample_weights, strict=True) if label == 0)
    total_w = pos_w + neg_w
    prob_pos = (pos_w / total_w) if total_w > 0.0 else 0.0

    if depth >= max_depth or len(X) < min_samples_split or pos_w == 0.0 or neg_w == 0.0:
        return _DecisionNode(prob_positive=prob_pos)

    n_total_features = len(X[0])
    feature_indices = rng.sample(range(n_total_features), min(max_features, n_total_features))

    best_gain = 0.0
    best_feat: int | None = None
    best_thresh: float | None = None
    parent_gini = _weighted_gini(neg_w, pos_w)

    for feat_idx in feature_indices:
        vals = sorted({row[feat_idx] for row in X})
        if len(vals) <= 1:
            continue
        if len(vals) > 16:
            step = max(1, len(vals) // 16)
            vals = vals[::step]

        thresholds = [(vals[i] + vals[i + 1]) / 2.0 for i in range(len(vals) - 1)]
        for thresh in thresholds:
            l_neg = l_pos = r_neg = r_pos = 0.0
            for row, label, w in zip(X, y, sample_weights, strict=True):
                if row[feat_idx] <= thresh:
                    if label == 1:
                        l_pos += w
                    else:
                        l_neg += w
                else:
                    if label == 1:
                        r_pos += w
                    else:
                        r_neg += w

            left_w = l_neg + l_pos
            right_w = r_neg + r_pos
            if left_w <= 0.0 or right_w <= 0.0:
                continue

            child_gini = (left_w / total_w) * _weighted_gini(l_neg, l_pos) + (
                right_w / total_w
            ) * _weighted_gini(r_neg, r_pos)
            gain = parent_gini - child_gini
            if gain > best_gain:
                best_gain = gain
                best_feat = feat_idx
                best_thresh = thresh

    if best_feat is None or best_thresh is None:
        return _DecisionNode(prob_positive=prob_pos)

    left_x, left_y, left_w_list = [], [], []
    right_x, right_y, right_w_list = [], [], []
    for row, label, w in zip(X, y, sample_weights, strict=True):
        if row[best_feat] <= best_thresh:
            left_x.append(row)
            left_y.append(label)
            left_w_list.append(w)
        else:
            right_x.append(row)
            right_y.append(label)
            right_w_list.append(w)

    return _DecisionNode(
        feature_idx=best_feat,
        threshold=best_thresh,
        left=_build_cart_tree(
            left_x,
            left_y,
            left_w_list,
            depth + 1,
            max_depth,
            min_samples_split,
            max_features,
            rng,
        ),
        right=_build_cart_tree(
            right_x,
            right_y,
            right_w_list,
            depth + 1,
            max_depth,
            min_samples_split,
            max_features,
            rng,
        ),
        prob_positive=prob_pos,
    )


def _predict_tree(point: Sequence[float], node: _DecisionNode) -> float:
    if (
        node.feature_idx is None
        or node.threshold is None
        or node.left is None
        or node.right is None
    ):
        return node.prob_positive
    if point[node.feature_idx] <= node.threshold:
        return _predict_tree(point, node.left)
    return _predict_tree(point, node.right)


def apply_imbalance_strategy(
    X: list[list[float]],
    y: list[int],
    method: str,
    seed: int = 42,
) -> tuple[list[list[float]], list[int], list[float]]:
    """Apply configured class imbalance handling (FR-ML-04).

    Returns:
        Tuple of (resampled_X, resampled_y, sample_weights).
    """
    if method not in VALID_IMBALANCE_METHODS:
        raise ValueError(
            f"Invalid imbalance_method '{method}'. Must be one of {VALID_IMBALANCE_METHODS}."
        )

    n = len(y)
    counts = Counter(y)
    if method == "none" or len(counts) < 2:
        return X, y, [1.0] * n

    if method == "class_weight":
        n_classes = len(counts)
        class_weights = {cls: n / (n_classes * cnt) for cls, cnt in counts.items()}
        weights = [class_weights[label] for label in y]
        return X, y, weights

    rng = random.Random(seed)
    pos_indices = [i for i, label in enumerate(y) if label == 1]
    neg_indices = [i for i, label in enumerate(y) if label == 0]

    if method == "oversample":
        target = max(len(pos_indices), len(neg_indices))
        minority = pos_indices if len(pos_indices) < len(neg_indices) else neg_indices
        majority = neg_indices if minority is pos_indices else pos_indices
        extra = [rng.choice(minority) for _ in range(target - len(minority))]
        chosen = majority + minority + extra
    else:  # undersample
        target = min(len(pos_indices), len(neg_indices))
        minority = pos_indices if len(pos_indices) < len(neg_indices) else neg_indices
        majority = neg_indices if minority is pos_indices else pos_indices
        sub_maj = rng.sample(majority, target)
        chosen = minority + sub_maj

    rng.shuffle(chosen)
    new_x = [X[i] for i in chosen]
    new_y = [y[i] for i in chosen]
    return new_x, new_y, [1.0] * len(chosen)


class SupervisedClassifier:
    """Supervised Random Forest / gradient-boosted intrusion classifier (FR-ML-02..04).

    Uses pure-Python Random Forest by default so core/dev tests require no heavy C extensions,
    and optionally delegates to `scikit-learn` or `xgboost` when requested and available.
    """

    def __init__(
        self,
        algorithm: str = "random_forest",
        n_estimators: int = 25,
        max_depth: int = 8,
        imbalance_method: str = "class_weight",
        seed: int = 42,
        threshold: float = 0.80,
        backend: str = "auto",
    ) -> None:
        if imbalance_method not in VALID_IMBALANCE_METHODS:
            raise ValueError(
                f"Invalid imbalance_method '{imbalance_method}'. "
                f"Must be one of {VALID_IMBALANCE_METHODS}."
            )
        self.algorithm = algorithm
        self.n_estimators = int(n_estimators)
        self.max_depth = int(max_depth)
        self.imbalance_method = imbalance_method
        self.seed = int(seed)
        self.threshold = float(threshold)
        self.backend = backend

        self._trees: list[_DecisionNode] = []
        self._external_model: Any = None
        self._active_backend: str = "pure_python"
        self._is_fitted: bool = False

    def fit(self, data: Sequence[Any], labels: Sequence[int]) -> SupervisedClassifier:
        """Train supervised classifier on labelled flow features (FR-ML-02, FR-ML-03)."""
        matrix = _extract_feature_matrix(data)
        y = [int(lbl) for lbl in labels]
        if len(matrix) != len(y):
            raise ValueError("Feature matrix and labels must have equal length.")
        if not matrix:
            raise ValueError("Training dataset cannot be empty.")

        X_train, y_train, weights = apply_imbalance_strategy(
            matrix, y, method=self.imbalance_method, seed=self.seed
        )

        if self.backend in ("sklearn", "xgboost"):
            self._fit_external(X_train, y_train, weights)
            self._is_fitted = True
            return self

        rng = random.Random(self.seed)
        n_samples = len(X_train)
        n_features = len(X_train[0])
        max_features = max(1, int(math.sqrt(n_features)))

        self._trees = []
        for _ in range(self.n_estimators):
            boot_indices = [rng.randrange(n_samples) for _ in range(n_samples)]
            bx = [X_train[i] for i in boot_indices]
            by = [y_train[i] for i in boot_indices]
            bw = [weights[i] for i in boot_indices]
            tree = _build_cart_tree(
                bx,
                by,
                bw,
                depth=0,
                max_depth=self.max_depth,
                min_samples_split=2,
                max_features=max_features,
                rng=rng,
            )
            self._trees.append(tree)

        self._active_backend = "pure_python"
        self._is_fitted = True
        return self

    def _fit_external(
        self,
        X_train: list[list[float]],
        y_train: list[int],
        weights: list[float],
    ) -> None:
        if self.backend == "xgboost":
            try:
                import xgboost as xgb
            except ImportError as exc:
                raise ImportError("xgboost is required for backend='xgboost'.") from exc
            model = xgb.XGBClassifier(
                n_estimators=self.n_estimators,
                max_depth=self.max_depth,
                random_state=self.seed,
                eval_metric="logloss",
            )
            model.fit(X_train, y_train, sample_weight=weights)
            self._external_model = model
            self._active_backend = "xgboost"
        else:
            try:
                from sklearn.ensemble import RandomForestClassifier
            except ImportError as exc:
                raise ImportError("scikit-learn is required for backend='sklearn'.") from exc
            model = RandomForestClassifier(
                n_estimators=self.n_estimators,
                max_depth=self.max_depth,
                random_state=self.seed,
            )
            model.fit(X_train, y_train, sample_weight=weights)
            self._external_model = model
            self._active_backend = "sklearn"

    def predict_proba(self, data: Sequence[Any]) -> list[list[float]]:
        """Predict [benign_prob, attack_prob] strictly from flow feature vectors (FR-ML-10)."""
        if not self._is_fitted:
            raise RuntimeError("SupervisedClassifier must be fitted before prediction.")

        matrix = _extract_feature_matrix(data)
        if self._external_model is not None:
            raw = self._external_model.predict_proba(matrix)
            return [[float(p[0]), float(p[1])] for p in raw]

        probs: list[list[float]] = []
        n_trees = len(self._trees)
        for row in matrix:
            p_pos = sum(_predict_tree(row, tree) for tree in self._trees) / n_trees
            p_pos = max(0.0, min(1.0, p_pos))
            probs.append([1.0 - p_pos, p_pos])
        return probs

    def predict(self, data: Sequence[Any], threshold: float | None = None) -> list[int]:
        """Classify samples using configured or custom operating threshold."""
        thresh = self.threshold if threshold is None else float(threshold)
        return [1 if p[1] >= thresh else 0 for p in self.predict_proba(data)]

    def tune_threshold(
        self,
        data: Sequence[Any],
        labels: Sequence[int],
        target_fpr: float = 0.001,
    ) -> float:
        """Tune operating threshold on validation set to keep FPR <= target_fpr (FR-ML-08)."""
        if not (0.0 < target_fpr < 1.0):
            raise ValueError(f"target_fpr must be in (0, 1); got {target_fpr}")

        probs = [p[1] for p in self.predict_proba(data)]
        neg_scores = sorted(prob for prob, lbl in zip(probs, labels, strict=True) if int(lbl) == 0)
        if not neg_scores:
            return self.threshold

        n_neg = len(neg_scores)
        idx = min(n_neg - 1, max(0, int(math.ceil((1.0 - target_fpr) * n_neg)) - 1))
        self.threshold = float(min(1.0, neg_scores[idx] + 1e-6))
        return self.threshold

    def build_metadata(
        self,
        model_id: str = "rf_v1",
        training_data_sha256: str = "",
        metrics: dict[str, float] | None = None,
    ) -> ModelMetadata:
        """Build SRS Section 7.5 ModelMetadata recording imbalance method and versions."""
        lib_versions: dict[str, str] = {"backend": self._active_backend}
        if self._active_backend == "sklearn":
            import sklearn

            lib_versions["scikit-learn"] = sklearn.__version__
        elif self._active_backend == "xgboost":
            import xgboost

            lib_versions["xgboost"] = xgboost.__version__

        return ModelMetadata(
            model_id=model_id,
            algorithm=self.algorithm,
            seed=self.seed,
            feature_schema_version=FEATURE_SCHEMA_VERSION,
            training_data_sha256=training_data_sha256,
            library_versions=lib_versions,
            imbalance_method=self.imbalance_method,
            threshold=self.threshold,
            metrics=dict(metrics or {}),
        )


def feature_names() -> tuple[str, ...]:
    """Return ordered supervised input feature names."""
    return FLOW_FEATURE_NAMES
