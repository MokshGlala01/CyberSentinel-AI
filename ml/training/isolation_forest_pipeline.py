"""Unsupervised Isolation Forest pipeline for UNSW-NB15 network anomaly detection."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
from ml.evaluation.metrics import (
    build_anomaly_score_distribution,
    compute_binary_classification_metrics,
)
from ml.preprocessing.dataset_loader import DatasetSplit, load_unsw_nb15
from ml.preprocessing.pipeline import (
    build_preprocessing_pipeline,
    extract_transformed_feature_names,
)
from ml.preprocessing.schema import FEATURE_SCHEMA_SPEC, RANDOM_SEED
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

MODEL_NAME = "unsw_nb15_isolation_forest"
MODEL_VERSION = "1.0.0"

MODEL_LIMITATIONS = [
    (
        "Trained exclusively on Normal UNSW-NB15 network-flow baselines; "
        "flags statistical deviations rather than signature-verified attack families."
    ),
    (
        "High sensitivity to flow-rate spikes can increase false positives under "
        "sudden benign traffic bursts."
    ),
    (
        "Requires exact 34 UNSW-NB15 flow features; raw Wazuh/Snort payloads lacking "
        "flow statistics are rejected as Not Evaluated."
    ),
]


def _normalize_anomaly_scores(
    raw_decision: np.ndarray, low_bound: float, high_bound: float
) -> np.ndarray:
    """Map IsolationForest decision_function (higher=inlier) to [0, 1] risk (higher=anomaly)."""
    span = high_bound - low_bound
    if span <= 1e-9:
        return np.zeros_like(raw_decision, dtype=np.float64)
    normalized = (high_bound - raw_decision) / span
    return np.clip(normalized, 0.0, 1.0)


def train_isolation_forest_pipeline(
    split: DatasetSplit | None = None,
    *,
    datasets_dir: Path | str | None = None,
    model_output_path: Path | str | None = None,
    report_output_path: Path | str | None = None,
    random_state: int = RANDOM_SEED,
) -> Dict[str, Any]:
    """Fit preprocessor & IsolationForest on normal training traffic only; evaluate on X_test."""
    if split is None:
        split = load_unsw_nb15(datasets_dir=datasets_dir)

    ml_root = Path(__file__).resolve().parents[1]
    model_path = (
        Path(model_output_path)
        if model_output_path
        else ml_root / "models" / "isolation_forest_unsw_nb15_v1.joblib"
    )
    model_path.parent.mkdir(parents=True, exist_ok=True)

    # Split training data cleanly for hyperparameter evaluation without touching X_test
    X_subtrain, X_val, y_subtrain, y_val = train_test_split(
        split.X_train,
        split.y_train,
        test_size=0.2,
        stratify=split.y_train,
        random_state=random_state,
    )
    X_subtrain_normal = X_subtrain[y_subtrain == 0]
    if X_subtrain_normal.empty:
        X_subtrain_normal = X_subtrain

    val_prep = build_preprocessing_pipeline(supervised_feature_percentile=None)
    X_sub_norm_t = val_prep.fit_transform(X_subtrain_normal)
    X_val_t = val_prep.transform(X_val)

    candidate_params: List[Dict[str, Any]] = [
        {"n_estimators": 150, "contamination": 0.05, "max_samples": 256},
        {"n_estimators": 150, "contamination": 0.10, "max_samples": 512},
        {"n_estimators": 200, "contamination": 0.15, "max_samples": 512},
    ]

    hyperparameter_trials: List[Dict[str, Any]] = []
    best_params = candidate_params[0]
    best_val_auc = -1.0

    for params in candidate_params:
        t0 = time.perf_counter()
        trial_iso = IsolationForest(
            n_estimators=params["n_estimators"],
            contamination=params["contamination"],
            max_samples=min(params["max_samples"], len(X_sub_norm_t)),
            n_jobs=-1,
            random_state=random_state,
        )
        trial_iso.fit(X_sub_norm_t)
        val_raw = -trial_iso.decision_function(X_val_t)
        val_auc = float(roc_auc_score(y_val, val_raw)) if len(np.unique(y_val)) == 2 else 0.5
        hyperparameter_trials.append(
            {
                "params": params,
                "validation_roc_auc": round(val_auc, 6),
                "trial_seconds": round(time.perf_counter() - t0, 4),
            }
        )
        if val_auc > best_val_auc:
            best_val_auc = val_auc
            best_params = params

    # Refit preprocessing & IsolationForest strictly on normal training rows
    X_train_normal = split.X_train[split.y_train == 0]
    if X_train_normal.empty:
        X_train_normal = split.X_train

    train_start = time.perf_counter()
    prep = build_preprocessing_pipeline(supervised_feature_percentile=None)
    iso = IsolationForest(
        n_estimators=best_params["n_estimators"],
        contamination=best_params["contamination"],
        max_samples=min(best_params["max_samples"], len(X_train_normal)),
        n_jobs=-1,
        random_state=random_state,
    )
    full_pipeline = Pipeline(
        steps=[
            *prep.steps,
            ("detector", iso),
        ]
    )
    full_pipeline.fit(X_train_normal)
    training_duration = time.perf_counter() - train_start

    # Calibrate anomaly score bounds from training data ONLY (zero test leakage)
    train_raw_decision = full_pipeline.decision_function(split.X_train)
    low_bound = float(np.percentile(train_raw_decision, 1.0))
    high_bound = float(np.percentile(train_raw_decision, 99.0))
    threshold_raw = 0.0
    threshold_normalized = float(
        _normalize_anomaly_scores(np.array([threshold_raw]), low_bound, high_bound)[0]
    )

    # Evaluate on held-out test split (-1 prediction -> anomaly class 1, 1 -> normal class 0)
    raw_preds = full_pipeline.predict(split.X_test)
    y_test_pred = np.where(raw_preds == -1, 1, 0)
    test_raw_decision = full_pipeline.decision_function(split.X_test)
    y_test_scores = _normalize_anomaly_scores(test_raw_decision, low_bound, high_bound)

    y_test_arr = split.y_test.to_numpy(dtype=np.int64)
    metrics = compute_binary_classification_metrics(
        y_test_arr,
        y_test_pred,
        y_test_scores,
        training_duration_seconds=training_duration,
        feature_importances=[],
    )
    metrics["selected_hyperparameters"] = best_params
    metrics["validation_roc_auc"] = round(best_val_auc, 6)
    metrics["hyperparameter_trials"] = hyperparameter_trials
    metrics["train_normal_samples"] = int(len(X_train_normal))
    metrics["anomaly_score_threshold"] = round(threshold_normalized, 4)
    metrics["anomaly_score_distribution"] = build_anomaly_score_distribution(
        y_test_scores, y_test_arr, bins=10
    )

    feature_names = extract_transformed_feature_names(prep)
    trained_at = datetime.now(timezone.utc).isoformat()
    bundle = {
        "pipeline": full_pipeline,
        "calibration": {
            "low_bound": low_bound,
            "high_bound": high_bound,
            "decision_threshold_normalized": threshold_normalized,
        },
        "model_name": MODEL_NAME,
        "version": MODEL_VERSION,
        "algorithm": "IsolationForest",
        "model_type": "anomaly_detection",
        "dataset_name": "UNSW-NB15 (Normal Baseline Subset)",
        "random_seed": random_state,
        "feature_schema": FEATURE_SCHEMA_SPEC,
        "transformed_feature_names": feature_names,
        "metrics": metrics,
        "limitations": MODEL_LIMITATIONS,
        "trained_at": trained_at,
    }
    joblib.dump(bundle, model_path, compress=3)

    summary = {
        "model_name": MODEL_NAME,
        "version": MODEL_VERSION,
        "algorithm": "IsolationForest",
        "model_type": "anomaly_detection",
        "dataset_name": "UNSW-NB15 (Normal Baseline Subset)",
        "artifact_path": str(model_path),
        "artifact_size_bytes": model_path.stat().st_size,
        "trained_at": trained_at,
        "metrics": metrics,
        "limitations": MODEL_LIMITATIONS,
    }

    if report_output_path is not None:
        rpath = Path(report_output_path)
        rpath.parent.mkdir(parents=True, exist_ok=True)
        rpath.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    return summary
