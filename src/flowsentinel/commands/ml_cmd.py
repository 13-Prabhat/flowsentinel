"""CLI handlers for `flowsentinel train` and `flowsentinel evaluate`.

Reference: FlowSentinel SRS v1.0 Section 5.6 (FR-ML-03),
Section 5.9 (FR-CLI-03), and Section 5.14 (FR-EVL-01..05).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from flowsentinel.detectors.ml.model import load_verified_model


def _ensure_scripts_on_path() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    if str(repo_root) not in sys.path and (repo_root / "scripts").is_dir():
        sys.path.insert(0, str(repo_root))


def run_train_cmd(
    dataset_path: str,
    model_type: str = "supervised",
    imbalance_method: str = "class_weight",
    seed: int = 42,
    target_fpr: float = 0.01,
    out_path: str = "models/rf_v1.pkl",
    output_format: str = "table",
) -> int:
    """Execute reproducible ML training and write SHA-256 verified artifact (FR-CLI-03)."""

    _ensure_scripts_on_path()
    from scripts.train import train_model_pipeline

    try:
        artifact = train_model_pipeline(
            dataset_path=dataset_path,
            out_model_path=out_path,
            model_type=model_type,
            imbalance_method=imbalance_method,
            seed=seed,
            target_fpr=target_fpr,
        )
    except Exception as exc:
        sys.stderr.write(f"Training failed: {exc}\n")
        return 1

    meta = artifact.metadata
    payload = {
        "model_id": meta.model_id,
        "algorithm": meta.algorithm,
        "model_path": str(out_path),
        "model_sha256": meta.model_sha256,
        "threshold": meta.threshold,
        "metrics": meta.metrics,
    }
    if output_format == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(f"Trained {meta.algorithm} ({meta.model_id}) -> {out_path}")
        print(f"Model SHA-256: {meta.model_sha256}")
        print(f"Threshold:     {meta.threshold:.4f}")
    return 0


def run_evaluate_cmd(
    model_path: str,
    dataset_path: str,
    report_dir: str = "reports",
    threshold: float | None = None,
    output_format: str = "table",
) -> int:
    """Evaluate a verified ML model against labelled dataset and write reports (FR-CLI-03)."""
    _ensure_scripts_on_path()
    from scripts.evaluate import (
        evaluate_predictions,
        export_threshold_sweep,
        write_evaluation_reports,
    )
    from scripts.train import load_feature_csv

    try:
        artifact = load_verified_model(model_path)
        X, y, _timestamps, _sha = load_feature_csv(dataset_path)
    except Exception as exc:
        sys.stderr.write(f"Evaluation failed: {exc}\n")
        return 1

    active_thresh = artifact.metadata.threshold if threshold is None else float(threshold)
    scores = [artifact.predict_score(row) for row in X]
    metrics = evaluate_predictions(y, scores, threshold=active_thresh)

    out_dir = Path(report_dir)
    md_path, json_path = write_evaluation_reports(
        report_dir=out_dir,
        public_metrics=metrics,
        seed=artifact.metadata.seed,
        config_summary={"threshold": active_thresh, "model_id": artifact.metadata.model_id},
    )
    sweep_path = out_dir / "threshold_sweep.csv"
    export_threshold_sweep(y, scores, sweep_path)

    if output_format == "json":
        print(
            json.dumps(
                {
                    "precision": round(metrics.precision, 4),
                    "recall": round(metrics.recall, 4),
                    "macro_f1": round(metrics.macro_f1, 4),
                    "fpr": round(metrics.fpr, 4),
                    "markdown_report": str(md_path),
                    "json_report": str(json_path),
                    "sweep_csv": str(sweep_path),
                },
                indent=2,
            )
        )
    else:
        print(f"Evaluation complete (threshold={active_thresh:.4f}):")
        print(f"  Precision={metrics.precision:.4f} Recall={metrics.recall:.4f}")
        print(f"  Macro-F1={metrics.macro_f1:.4f}  FPR={metrics.fpr:.4%}")
        print(f"  Reports written to {out_dir}")
    return 0
