"""Evaluation metric calculators for supervised classification and anomaly detection."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)


def _downsample_roc_curve(
    fpr: np.ndarray, tpr: np.ndarray, thresholds: np.ndarray, max_points: int = 45
) -> List[Dict[str, float]]:
    if len(fpr) <= max_points:
        indices = range(len(fpr))
    else:
        indices = np.linspace(0, len(fpr) - 1, num=max_points, dtype=int)

    points: List[Dict[str, float]] = []
    for idx in indices:
        thr = float(thresholds[idx])
        if not np.isfinite(thr):
            thr = 1.0 if thr > 0 else 0.0
        points.append(
            {
                "fpr": round(float(fpr[idx]), 4),
                "tpr": round(float(tpr[idx]), 4),
                "threshold": round(thr, 4),
            }
        )
    return points


def compute_binary_classification_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_scores: np.ndarray | None = None,
    *,
    training_duration_seconds: float,
    feature_importances: List[Dict[str, Any]] | None = None,
) -> Dict[str, Any]:
    """Calculate genuine evaluation metrics on held-out test ground truth."""
    y_true_arr = np.asarray(y_true, dtype=np.int64)
    y_pred_arr = np.asarray(y_pred, dtype=np.int64)

    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr_rate = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    roc_auc: float | None = None
    roc_points: List[Dict[str, float]] = []
    if y_scores is not None and len(np.unique(y_true_arr)) == 2:
        scores_arr = np.asarray(y_scores, dtype=np.float64)
        roc_auc = round(float(roc_auc_score(y_true_arr, scores_arr)), 6)
        fpr_curve, tpr_curve, thr_curve = roc_curve(y_true_arr, scores_arr)
        roc_points = _downsample_roc_curve(fpr_curve, tpr_curve, thr_curve)

    return {
        "accuracy": round(float(accuracy_score(y_true_arr, y_pred_arr)), 6),
        "precision": round(float(precision_score(y_true_arr, y_pred_arr, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true_arr, y_pred_arr, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_true_arr, y_pred_arr, zero_division=0)), 6),
        "roc_auc": roc_auc,
        "false_positive_rate": round(fpr_rate, 6),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "roc_curve": roc_points,
        "feature_importance": feature_importances or [],
        "training_duration_seconds": round(float(training_duration_seconds), 4),
        "test_samples": int(len(y_true_arr)),
    }


def build_anomaly_score_distribution(
    scores: np.ndarray, y_true: np.ndarray, bins: int = 10
) -> List[Dict[str, Any]]:
    """Aggregate normalized [0, 1] Isolation Forest anomaly scores by ground truth label."""
    scores_arr = np.clip(np.asarray(scores, dtype=np.float64), 0.0, 1.0)
    y_arr = np.asarray(y_true, dtype=np.int64)
    edges = np.linspace(0.0, 1.0, bins + 1)

    buckets: List[Dict[str, Any]] = []
    for idx in range(bins):
        low = float(edges[idx])
        high = float(edges[idx + 1])
        if idx == bins - 1:
            mask = (scores_arr >= low) & (scores_arr <= high)
        else:
            mask = (scores_arr >= low) & (scores_arr < high)
        normal_cnt = int(np.sum(mask & (y_arr == 0)))
        attack_cnt = int(np.sum(mask & (y_arr == 1)))
        buckets.append(
            {
                "bin_label": f"{low:.1f}-{high:.1f}",
                "min_score": round(low, 2),
                "max_score": round(high, 2),
                "normal_count": normal_cnt,
                "attack_count": attack_cnt,
            }
        )
    return buckets


def save_evaluation_report(report: Dict[str, Any], output_path: Path | str) -> Path:
    """Persist structured JSON evaluation report cleanly."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        **report,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target
