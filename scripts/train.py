"""Reproducible model training tool for Isolation Forest and Supervised classifiers.

Reference: FlowSentinel SRS v1.0 Section 5.6 (FR-ML-01, FR-ML-02, FR-ML-03, FR-ML-04,
FR-ML-06, FR-ML-08, FR-ML-10) & Section 7.5 (Model Metadata).

Usage:
    python scripts/train.py --dataset features.csv --model-type supervised --out models/rf_v1.pkl
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import sys
from pathlib import Path

from scripts.evaluate import evaluate_predictions, time_aware_split

from flowsentinel.detectors.ml.isolation_forest import IsolationForestModel
from flowsentinel.detectors.ml.model import (
    SafeModelArtifact,
    compute_file_sha256,
    save_model_artifact,
)
from flowsentinel.detectors.ml.supervised import SupervisedClassifier
from flowsentinel.features.schema import FLOW_FEATURE_NAMES


def load_feature_csv(
    csv_path: str | Path,
    label_column: str = "label",
) -> tuple[list[list[float]], list[int], list[float], str]:
    """Load flow feature rows, labels, and optional timestamps from a dataset CSV (FR-ML-10).

    Strictly extracts columns defined in `FLOW_FEATURE_NAMES` and never reads payload data.
    """
    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError(f"Training dataset not found: {path}")

    dataset_sha256 = compute_file_sha256(path)
    X: list[list[float]] = []
    y: list[int] = []
    timestamps: list[float] = []

    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            raise ValueError(f"Empty CSV dataset: {path}")

        for idx, row in enumerate(reader):
            vec = [float(row.get(name, 0.0) or 0.0) for name in FLOW_FEATURE_NAMES]
            raw_lbl = str(row.get(label_column, "0")).strip().lower()
            lbl = 0 if raw_lbl in ("0", "benign", "normal", "false", "") else 1
            ts_val = float(row.get("start_ts") or row.get("end_ts") or idx)

            X.append(vec)
            y.append(lbl)
            timestamps.append(ts_val)

    return X, y, timestamps, dataset_sha256


def compute_matrix_sha256(X: list[list[float]], y: list[int]) -> str:
    """Compute deterministic content hash over training vectors and labels (FR-ML-03)."""
    hasher = hashlib.sha256()
    for row, lbl in zip(X, y, strict=True):
        line = ",".join(f"{v:.6f}" for v in row) + f"|{lbl}\n"
        hasher.update(line.encode("utf-8"))
    return hasher.hexdigest().lower()


def train_model_pipeline(
    dataset_path: str | Path,
    out_model_path: str | Path,
    model_type: str = "supervised",
    imbalance_method: str = "class_weight",
    seed: int = 42,
    target_fpr: float = 0.01,
    n_estimators: int = 25,
) -> SafeModelArtifact:
    """Execute reproducible training, validation tuning, and SHA-256 artifact export."""
    X, y, timestamps, dataset_sha256 = load_feature_csv(dataset_path)
    if len(X) < 4:
        raise ValueError("Dataset must contain at least 4 rows for train/validation splitting.")

    # Chronological split avoids temporal leakage (FR-ML-05)
    paired_train, paired_val = time_aware_split(
        list(zip(X, y, strict=True)), timestamps=timestamps, train_ratio=0.8
    )
    X_train = [item[0] for item in paired_train]
    y_train = [item[1] for item in paired_train]
    X_val = [item[0] for item in paired_val]
    y_val = [item[1] for item in paired_val]

    if model_type == "isolation_forest":
        benign_train = [row for row, lbl in zip(X_train, y_train, strict=True) if lbl == 0]
        if not benign_train:
            benign_train = X_train
        model: IsolationForestModel | SupervisedClassifier = IsolationForestModel(
            n_estimators=n_estimators,
            seed=seed,
        ).fit(benign_train)

        benign_val = [row for row, lbl in zip(X_val, y_val, strict=True) if lbl == 0]
        if benign_val:
            model.tune_threshold(benign_val, target_fpr=target_fpr)
        val_scores = [model.anomaly_score(row) for row in X_val]
        eval_metrics = evaluate_predictions(y_val, val_scores, threshold=model.threshold)
        model_id = f"iforest_s{seed}"
    else:
        model = SupervisedClassifier(
            algorithm="RandomForest",
            n_estimators=n_estimators,
            imbalance_method=imbalance_method,
            seed=seed,
        ).fit(X_train, y_train)
        if any(lbl == 0 for lbl in y_val):
            model.tune_threshold(X_val, y_val, target_fpr=target_fpr)
        val_scores = [p[1] for p in model.predict_proba(X_val)]
        eval_metrics = evaluate_predictions(y_val, val_scores, threshold=model.threshold)
        model_id = f"rf_s{seed}"

    meta = model.build_metadata(
        model_id=model_id,
        training_data_sha256=dataset_sha256,
        metrics={
            "precision": round(eval_metrics.precision, 4),
            "recall": round(eval_metrics.recall, 4),
            "f1": round(eval_metrics.f1, 4),
            "macro_f1": round(eval_metrics.macro_f1, 4),
            "fpr": round(eval_metrics.fpr, 4),
        },
    )
    return save_model_artifact(model, meta, out_model_path)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for reproducible FlowSentinel model training (FR-ML-03)."""
    parser = argparse.ArgumentParser(description="Train FlowSentinel intrusion detection model.")
    parser.add_argument("--dataset", required=True, help="Path to labelled feature CSV.")
    parser.add_argument(
        "--model-type",
        choices=["supervised", "isolation_forest"],
        default="supervised",
        help="Model family to train (default: supervised).",
    )
    parser.add_argument(
        "--imbalance-method",
        choices=["none", "class_weight", "oversample", "undersample"],
        default="class_weight",
        help="Class imbalance strategy for supervised classifier.",
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed.")
    parser.add_argument("--target-fpr", type=float, default=0.01, help="Validation target FPR.")
    parser.add_argument("--out", default="models/rf_v1.pkl", help="Output model artifact path.")
    args = parser.parse_args(argv)

    artifact = train_model_pipeline(
        dataset_path=args.dataset,
        out_model_path=args.out,
        model_type=args.model_type,
        imbalance_method=args.imbalance_method,
        seed=args.seed,
        target_fpr=args.target_fpr,
    )
    print(
        f"Saved verified model '{artifact.metadata.model_id}' "
        f"(sha256={artifact.metadata.model_sha256[:12]}..., "
        f"threshold={artifact.metadata.threshold:.4f}) to {args.out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
