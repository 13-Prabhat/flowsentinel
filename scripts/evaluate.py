from __future__ import annotations

import argparse
import csv
import json
import platform
import sys
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class ConfusionMatrix:
    """Binary classification confusion matrix counts (NFR-ACC-04, Appendix A.3)."""

    tp: int
    fn: int
    fp: int
    tn: int

    @property
    def total(self) -> int:
        return self.tp + self.fn + self.fp + self.tn

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return (self.tp / denom) if denom > 0 else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return (self.tp / denom) if denom > 0 else 0.0

    @property
    def f1(self) -> float:
        p = self.precision
        r = self.recall
        return (2.0 * p * r / (p + r)) if (p + r) > 0.0 else 0.0

    @property
    def fpr(self) -> float:
        denom = self.fp + self.tn
        return (self.fp / denom) if denom > 0 else 0.0

    @property
    def accuracy(self) -> float:
        total = self.total
        return ((self.tp + self.tn) / total) if total > 0 else 0.0


@dataclass(frozen=True, slots=True)
class EvaluationMetrics:
    """Comprehensive evaluation summary matching FR-EVL-01 and NFR-ACC-03..04."""

    confusion_matrix: ConfusionMatrix
    precision: float
    recall: float
    f1: float
    macro_f1: float
    fpr: float
    roc_auc: float
    pr_auc: float
    per_attack_recall: dict[str, float]


def compute_confusion_matrix(
    y_true: Sequence[int],
    y_scores: Sequence[float],
    threshold: float = 0.5,
) -> ConfusionMatrix:
    """Compute TP, FN, FP, TN at a specified score threshold."""
    if len(y_true) != len(y_scores):
        raise ValueError("y_true and y_scores must have identical lengths.")

    tp = fn = fp = tn = 0
    for truth, score in zip(y_true, y_scores, strict=True):
        pred = 1 if score >= threshold else 0
        actual = 1 if int(truth) != 0 else 0
        if actual == 1 and pred == 1:
            tp += 1
        elif actual == 1 and pred == 0:
            fn += 1
        elif actual == 0 and pred == 1:
            fp += 1
        else:
            tn += 1
    return ConfusionMatrix(tp=tp, fn=fn, fp=fp, tn=tn)


def compute_roc_auc(y_true: Sequence[int], y_scores: Sequence[float]) -> float:
    """Compute exact trapezoidal ROC-AUC without requiring external libraries (FR-EVL-01)."""
    n_pos = sum(1 for y in y_true if int(y) != 0)
    n_neg = len(y_true) - n_pos
    if n_pos == 0 or n_neg == 0:
        return 0.0

    paired = sorted(zip(y_scores, y_true, strict=True), key=lambda p: p[0], reverse=True)
    tp = fp = 0
    prev_fpr = prev_tpr = 0.0
    auc = 0.0

    for i, (_, truth) in enumerate(paired):
        if int(truth) != 0:
            tp += 1
        else:
            fp += 1
        is_last = i == len(paired) - 1
        if is_last or paired[i + 1][0] != paired[i][0]:
            tpr = tp / n_pos
            fpr = fp / n_neg
            auc += 0.5 * (fpr - prev_fpr) * (tpr + prev_tpr)
            prev_fpr, prev_tpr = fpr, tpr

    return max(0.0, min(1.0, auc))


def compute_pr_auc(y_true: Sequence[int], y_scores: Sequence[float]) -> float:
    """Compute area under the Precision-Recall curve (PR-AUC) (FR-EVL-01)."""
    n_pos = sum(1 for y in y_true if int(y) != 0)
    if n_pos == 0:
        return 0.0

    paired = sorted(zip(y_scores, y_true, strict=True), key=lambda p: p[0], reverse=True)
    tp = fp = 0
    prev_recall = 0.0
    pr_auc = 0.0

    for i, (_, truth) in enumerate(paired):
        if int(truth) != 0:
            tp += 1
        else:
            fp += 1
        is_last = i == len(paired) - 1
        if is_last or paired[i + 1][0] != paired[i][0]:
            recall = tp / n_pos
            precision = tp / (tp + fp)
            pr_auc += (recall - prev_recall) * precision
            prev_recall = recall

    return max(0.0, min(1.0, pr_auc))


def evaluate_predictions(
    y_true: Sequence[int],
    y_scores: Sequence[float],
    threshold: float = 0.5,
    attack_classes: Sequence[str] | None = None,
) -> EvaluationMetrics:
    """Compute complete classification metrics and confusion matrix (FR-EVL-01, NFR-ACC-04)."""
    cm = compute_confusion_matrix(y_true, y_scores, threshold=threshold)

    neg_prec = (cm.tn / (cm.tn + cm.fn)) if (cm.tn + cm.fn) > 0 else 0.0
    neg_rec = (cm.tn / (cm.tn + cm.fp)) if (cm.tn + cm.fp) > 0 else 0.0
    neg_f1 = (2.0 * neg_prec * neg_rec / (neg_prec + neg_rec)) if (neg_prec + neg_rec) > 0 else 0.0
    macro_f1 = 0.5 * (cm.f1 + neg_f1)

    per_attack: dict[str, float] = {}
    if attack_classes is not None:
        if len(attack_classes) != len(y_true):
            raise ValueError("attack_classes length must match y_true.")
        grouped_total: dict[str, int] = defaultdict(int)
        grouped_tp: dict[str, int] = defaultdict(int)
        for truth, score, cls_name in zip(y_true, y_scores, attack_classes, strict=True):
            if int(truth) != 0:
                grouped_total[cls_name] += 1
                if score >= threshold:
                    grouped_tp[cls_name] += 1
        for cls_name, count in grouped_total.items():
            per_attack[cls_name] = grouped_tp[cls_name] / count if count > 0 else 0.0

    return EvaluationMetrics(
        confusion_matrix=cm,
        precision=cm.precision,
        recall=cm.recall,
        f1=cm.f1,
        macro_f1=macro_f1,
        fpr=cm.fpr,
        roc_auc=compute_roc_auc(y_true, y_scores),
        pr_auc=compute_pr_auc(y_true, y_scores),
        per_attack_recall=per_attack,
    )


def time_aware_split(
    records: Sequence[Any],
    timestamps: Sequence[float],
    train_ratio: float = 0.8,
) -> tuple[list[Any], list[Any]]:
    """Split samples chronologically without future leakage (FR-ML-05)."""
    if len(records) != len(timestamps):
        raise ValueError("records and timestamps must have equal length.")
    if not (0.0 < train_ratio < 1.0):
        raise ValueError("train_ratio must be in (0, 1).")

    indexed = sorted(zip(timestamps, range(len(records)), strict=True), key=lambda x: x[0])
    cutoff = max(1, min(len(indexed) - 1, int(len(indexed) * train_ratio)))
    train_data = [records[idx] for _, idx in indexed[:cutoff]]
    test_data = [records[idx] for _, idx in indexed[cutoff:]]
    return train_data, test_data


def attack_type_aware_split(
    records: Sequence[Any],
    attack_labels: Sequence[str],
    held_out_attacks: Sequence[str],
) -> tuple[list[Any], list[Any]]:
    """Hold out unseen attack families to measure zero-day generalization (FR-ML-05)."""
    if len(records) != len(attack_labels):
        raise ValueError("records and attack_labels must have equal length.")
    held_out = set(held_out_attacks)
    train_data = [
        rec for rec, lbl in zip(records, attack_labels, strict=True) if lbl not in held_out
    ]
    test_data = [rec for rec, lbl in zip(records, attack_labels, strict=True) if lbl in held_out]
    return train_data, test_data


def compute_generalisation_gap(
    public_metrics: EvaluationMetrics,
    lab_metrics: EvaluationMetrics,
) -> dict[str, float]:
    """Quantify detection drop between public benchmarks and Docker lab captures (FR-EVL-02)."""
    return {
        "macro_f1_gap": round(public_metrics.macro_f1 - lab_metrics.macro_f1, 4),
        "recall_gap": round(public_metrics.recall - lab_metrics.recall, 4),
        "precision_gap": round(public_metrics.precision - lab_metrics.precision, 4),
        "fpr_diff": round(lab_metrics.fpr - public_metrics.fpr, 4),
    }


def export_threshold_sweep(
    y_true: Sequence[int],
    y_scores: Sequence[float],
    csv_path: str | Path,
    steps: int = 21,
) -> list[dict[str, float]]:
    """Compute Precision-Recall threshold operating curve and export to CSV (FR-EVL-05)."""
    rows: list[dict[str, float]] = []
    for i in range(steps):
        thresh = round(i / max(1, steps - 1), 4)
        cm = compute_confusion_matrix(y_true, y_scores, threshold=thresh)
        rows.append(
            {
                "threshold": thresh,
                "precision": round(cm.precision, 4),
                "recall": round(cm.recall, 4),
                "f1": round(cm.f1, 4),
                "fpr": round(cm.fpr, 4),
                "tp": float(cm.tp),
                "fp": float(cm.fp),
                "tn": float(cm.tn),
                "fn": float(cm.fn),
            }
        )

    out_path = Path(csv_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["threshold", "precision", "recall", "f1", "fpr", "tp", "fp", "tn", "fn"],
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)

    return rows


def write_evaluation_reports(
    report_dir: str | Path,
    public_metrics: EvaluationMetrics,
    lab_metrics: EvaluationMetrics | None = None,
    seed: int = 42,
    config_summary: dict[str, Any] | None = None,
) -> tuple[Path, Path]:
    """Write reproducible JSON and Markdown evaluation reports (FR-EVL-03, NFR-ACC-04)."""
    out_dir = Path(report_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    gap = compute_generalisation_gap(public_metrics, lab_metrics) if lab_metrics else None
    payload: dict[str, Any] = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": seed,
        "library_versions": {"python": platform.python_version()},
        "config": config_summary or {},
        "public_evaluation": {
            "precision": round(public_metrics.precision, 4),
            "recall": round(public_metrics.recall, 4),
            "f1": round(public_metrics.f1, 4),
            "macro_f1": round(public_metrics.macro_f1, 4),
            "fpr": round(public_metrics.fpr, 4),
            "roc_auc": round(public_metrics.roc_auc, 4),
            "pr_auc": round(public_metrics.pr_auc, 4),
            "confusion_matrix": asdict(public_metrics.confusion_matrix),
            "per_attack_recall": public_metrics.per_attack_recall,
        },
        "lab_evaluation": (
            {
                "precision": round(lab_metrics.precision, 4),
                "recall": round(lab_metrics.recall, 4),
                "f1": round(lab_metrics.f1, 4),
                "macro_f1": round(lab_metrics.macro_f1, 4),
                "fpr": round(lab_metrics.fpr, 4),
                "roc_auc": round(lab_metrics.roc_auc, 4),
                "pr_auc": round(lab_metrics.pr_auc, 4),
                "confusion_matrix": asdict(lab_metrics.confusion_matrix),
                "per_attack_recall": lab_metrics.per_attack_recall,
            }
            if lab_metrics
            else None
        ),
        "generalisation_gap": gap,
    }

    json_path = out_dir / "evaluation_report.json"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    cm = public_metrics.confusion_matrix
    md_lines = [
        "# FlowSentinel Model Evaluation Report",
        "",
        f"- **Generated (UTC):** {payload['generated_utc']}",
        f"- **Random Seed:** `{seed}`",
        f"- **Python Version:** `{payload['library_versions']['python']}`",
        "",
        "## Public Dataset Results",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Precision | {public_metrics.precision:.4f} |",
        f"| Recall | {public_metrics.recall:.4f} |",
        f"| F1 Score | {public_metrics.f1:.4f} |",
        f"| Macro-Averaged F1 | {public_metrics.macro_f1:.4f} |",
        f"| False Positive Rate (FPR) | {public_metrics.fpr:.4%} |",
        f"| ROC-AUC | {public_metrics.roc_auc:.4f} |",
        f"| PR-AUC | {public_metrics.pr_auc:.4f} |",
        "",
        "### Confusion Matrix (Public)",
        "",
        f"- **TP:** {cm.tp} | **FN:** {cm.fn}",
        f"- **FP:** {cm.fp} | **TN:** {cm.tn}",
    ]

    if lab_metrics and gap:
        lcm = lab_metrics.confusion_matrix
        md_lines.extend(
            [
                "",
                "## Lab Traffic Results & Generalisation Gap",
                "",
                f"- **Lab Macro-F1:** {lab_metrics.macro_f1:.4f}",
                f"- **Lab Confusion Matrix:** TP={lcm.tp}, FN={lcm.fn}, FP={lcm.fp}, TN={lcm.tn}",
                f"- **Macro-F1 Generalisation Gap:** {gap['macro_f1_gap']:+.4f}",
                f"- **Recall Generalisation Gap:** {gap['recall_gap']:+.4f}",
            ]
        )

    md_path = out_dir / "evaluation_report.md"
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return md_path, json_path


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for FlowSentinel offline evaluation reporting."""
    parser = argparse.ArgumentParser(
        description="Evaluate FlowSentinel predictions and export reports."
    )
    parser.add_argument("--report-dir", default="reports", help="Output directory for reports.")
    parser.add_argument("--threshold", type=float, default=0.80, help="Decision threshold [0..1].")
    args = parser.parse_args(argv)

    print(
        f"FlowSentinel evaluation utility ready (report_dir={args.report_dir}, "
        f"threshold={args.threshold:.2f})."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
