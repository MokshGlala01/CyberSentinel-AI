"""Supervised Random Forest training pipeline for UNSW-NB15 network intrusion detection."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
from ml.evaluation.metrics import compute_binary_classification_metrics
from ml.preprocessing.dataset_loader import DatasetSplit, load_unsw_nb15
from ml.preprocessing.pipeline import (
    build_preprocessing_pipeline,
    extract_transformed_feature_names,
)
from ml.preprocessing.schema import FEATURE_SCHEMA_SPEC, RANDOM_SEED
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

MODEL_NAME = "unsw_nb15_random_forest"
MODEL_VERSION = "1.0.0"

MODEL_LIMITATIONS = [
    (
        "Trained strictly on the 2015 UNSW-NB15 synthetic network-flow benchmark; "
        "domain shift applies to modern encrypted enterprise traffic."
    ),
    (
        "Requires all 34 network-flow features (dur, spkts, dpkts, sbytes, dbytes, sinpkt, etc.); "
        "cannot evaluate raw Wazuh host alerts or Snort signature text lacking flow telemetry."
    ),
    (
        "Binary attack probability supports analyst triage only and must never trigger "
        "autonomous destructive response actions."
    ),
]


def train_random_forest_pipeline(
    split: DatasetSplit | None = None,
    *,
    datasets_dir: Path | str | None = None,
    model_output_path: Path | str | None = None,
    report_output_path: Path | str | None = None,
    random_state: int = RANDOM_SEED,
) -> Dict[str, Any]:
    """Train, tune hyperparameters on train-only split, evaluate on test split, and serialize."""
    if split is None:
        split = load_unsw_nb15(datasets_dir=datasets_dir)

    ml_root = Path(__file__).resolve().parents[1]
    model_path = (
        Path(model_output_path)
        if model_output_path
        else ml_root / "models" / "random_forest.joblib"
    )
    model_path.parent.mkdir(parents=True, exist_ok=True)

    # Hold out a stratified validation split purely from X_train so X_test stays untouched
    X_subtrain, X_val, y_subtrain, y_val = train_test_split(
        split.X_train,
        split.y_train,
        test_size=0.2,
        stratify=split.y_train,
        random_state=random_state,
    )

    candidate_params: List[Dict[str, Any]] = [
        {"n_estimators": 80, "max_depth": 14, "min_samples_leaf": 3},
        {"n_estimators": 120, "max_depth": 18, "min_samples_leaf": 2},
        {"n_estimators": 120, "max_depth": None, "min_samples_leaf": 2},
    ]

    val_prep = build_preprocessing_pipeline(supervised_feature_percentile=90)
    X_subtrain_t = val_prep.fit_transform(X_subtrain, y_subtrain)
    X_val_t = val_prep.transform(X_val)

    hyperparameter_trials: List[Dict[str, Any]] = []
    best_params = candidate_params[0]
    best_val_f1 = -1.0

    for params in candidate_params:
        t0 = time.perf_counter()
        trial_clf = RandomForestClassifier(
            n_estimators=params["n_estimators"],
            max_depth=params["max_depth"],
            min_samples_leaf=params["min_samples_leaf"],
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=random_state,
        )
        trial_clf.fit(X_subtrain_t, y_subtrain)
        val_preds = trial_clf.predict(X_val_t)
        val_f1 = float(f1_score(y_val, val_preds, zero_division=0))
        hyperparameter_trials.append(
            {
                "params": params,
                "validation_f1": round(val_f1, 6),
                "trial_seconds": round(time.perf_counter() - t0, 4),
            }
        )
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_params = params

    # Refit preprocessing + selected classifier strictly on full training split
    train_start = time.perf_counter()
    prep = build_preprocessing_pipeline(supervised_feature_percentile=90)
    clf = RandomForestClassifier(
        n_estimators=best_params["n_estimators"],
        max_depth=best_params["max_depth"],
        min_samples_leaf=best_params["min_samples_leaf"],
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=random_state,
    )
    full_pipeline = Pipeline(
        steps=[
            *prep.steps,
            ("classifier", clf),
        ]
    )
    full_pipeline.fit(split.X_train, split.y_train)
    training_duration = time.perf_counter() - train_start

    # Held-out test evaluation
    y_test_pred = full_pipeline.predict(split.X_test)
    y_test_prob = full_pipeline.predict_proba(split.X_test)[:, 1]

    feature_names = extract_transformed_feature_names(prep)
    importances = full_pipeline.named_steps["classifier"].feature_importances_
    paired = sorted(
        zip(feature_names, importances),
        key=lambda x: float(x[1]),
        reverse=True,
    )[:15]
    top_features = [
        {"feature": name, "importance": round(float(score), 6)} for name, score in paired
    ]

    metrics = compute_binary_classification_metrics(
        split.y_test.to_numpy(dtype=np.int64),
        np.asarray(y_test_pred, dtype=np.int64),
        np.asarray(y_test_prob, dtype=np.float64),
        training_duration_seconds=training_duration,
        feature_importances=top_features,
    )
    metrics["selected_hyperparameters"] = best_params
    metrics["validation_f1_score"] = round(best_val_f1, 6)
    metrics["hyperparameter_trials"] = hyperparameter_trials
    metrics["train_samples"] = int(len(split.X_train))

    trained_at = datetime.now(timezone.utc).isoformat()
    bundle = {
        "pipeline": full_pipeline,
        "model_name": MODEL_NAME,
        "version": MODEL_VERSION,
        "algorithm": "RandomForestClassifier",
        "model_type": "supervised_classification",
        "dataset_name": "UNSW-NB15",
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
        "algorithm": "RandomForestClassifier",
        "model_type": "supervised_classification",
        "dataset_name": "UNSW-NB15",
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

    # Also write feature_schema.json cleanly alongside model artifacts
    schema_path = model_path.parent / "feature_schema.json"
    schema_path.write_text(
        json.dumps(
            {
                "dataset": "UNSW-NB15",
                "feature_count": len(FEATURE_SCHEMA_SPEC),
                "features": FEATURE_SCHEMA_SPEC,
                "excluded_leakage_columns": ["id", "label", "attack_cat"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    return summary
