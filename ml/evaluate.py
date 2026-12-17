"""CLI evaluation runner loading serialized ML artifacts and held-out UNSW-NB15 test data."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

import joblib
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ml.evaluation.metrics import (  # noqa: E402
    build_anomaly_score_distribution,
    compute_binary_classification_metrics,
    save_evaluation_report,
)
from ml.preprocessing.dataset_loader import DatasetNotAvailableError, load_unsw_nb15  # noqa: E402
from ml.preprocessing.eda import run_eda  # noqa: E402
from ml.training.isolation_forest_pipeline import _normalize_anomaly_scores  # noqa: E402


def evaluate_serialized_models(ml_root: Path | None = None) -> Dict[str, Any]:
    """Re-evaluate saved Joblib models on held-out UNSW-NB15 test split cleanly."""
    root = ml_root or Path(__file__).resolve().parent
    split = load_unsw_nb15(root / "datasets")
    eda_summary = run_eda(split, output_path=root / "evaluation" / "eda_summary.json")

    rf_path = root / "models" / "random_forest.joblib"
    if not rf_path.is_file():
        rf_path = root / "models" / "random_forest_unsw_nb15_v1.joblib"
    iso_path = root / "models" / "isolation_forest.joblib"
    if not iso_path.is_file():
        iso_path = root / "models" / "isolation_forest_unsw_nb15_v1.joblib"
    if not rf_path.is_file() or not iso_path.is_file():
        raise FileNotFoundError(
            "Serialized models not found in ml/models/. Run train_random_forest.py and "
            "train_isolation_forest.py first."
        )

    rf_bundle = joblib.load(rf_path)
    iso_bundle = joblib.load(iso_path)

    rf_pipe = rf_bundle["pipeline"]
    rf_pred = rf_pipe.predict(split.X_test)
    rf_prob = rf_pipe.predict_proba(split.X_test)[:, 1]
    rf_metrics = compute_binary_classification_metrics(
        split.y_test.to_numpy(dtype=np.int64),
        np.asarray(rf_pred, dtype=np.int64),
        np.asarray(rf_prob, dtype=np.float64),
        training_duration_seconds=float(rf_bundle["metrics"]["training_duration_seconds"]),
        feature_importances=rf_bundle["metrics"].get("feature_importance", []),
    )
    rf_metrics["selected_hyperparameters"] = rf_bundle["metrics"].get(
        "selected_hyperparameters", {}
    )
    rf_metrics["train_samples"] = int(len(split.X_train))

    iso_pipe = iso_bundle["pipeline"]
    calib = iso_bundle["calibration"]
    iso_raw_pred = iso_pipe.predict(split.X_test)
    iso_pred = np.where(iso_raw_pred == -1, 1, 0)
    iso_scores = _normalize_anomaly_scores(
        iso_pipe.decision_function(split.X_test),
        float(calib["low_bound"]),
        float(calib["high_bound"]),
    )
    y_test_arr = split.y_test.to_numpy(dtype=np.int64)
    iso_metrics = compute_binary_classification_metrics(
        y_test_arr,
        iso_pred,
        iso_scores,
        training_duration_seconds=float(iso_bundle["metrics"]["training_duration_seconds"]),
        feature_importances=[],
    )
    iso_metrics["anomaly_score_threshold"] = calib.get("decision_threshold_normalized", 0.5)
    iso_metrics["anomaly_score_distribution"] = build_anomaly_score_distribution(
        iso_scores, y_test_arr, bins=10
    )
    iso_metrics["selected_hyperparameters"] = iso_bundle["metrics"].get(
        "selected_hyperparameters", {}
    )

    # Extract 2 genuine sanitized flow examples from X_test for UI schema testing
    normal_idx = int(split.y_test[split.y_test == 0].index[0])
    attack_idx = int(split.y_test[split.y_test == 1].index[0])
    sample_flows = {
        "normal_sample": split.X_test.loc[normal_idx].to_dict(),
        "attack_sample": split.X_test.loc[attack_idx].to_dict(),
    }

    report = {
        "dataset": {
            "name": "UNSW-NB15",
            "train_rows": int(len(split.X_train)),
            "test_rows": int(len(split.X_test)),
            "eda_summary": eda_summary,
        },
        "models": {
            "random_forest": {
                "model_name": rf_bundle["model_name"],
                "version": rf_bundle["version"],
                "algorithm": rf_bundle["algorithm"],
                "model_type": rf_bundle["model_type"],
                "dataset_name": rf_bundle["dataset_name"],
                "artifact_path": str(rf_path.name),
                "trained_at": rf_bundle["trained_at"],
                "limitations": rf_bundle["limitations"],
                "metrics": rf_metrics,
            },
            "isolation_forest": {
                "model_name": iso_bundle["model_name"],
                "version": iso_bundle["version"],
                "algorithm": iso_bundle["algorithm"],
                "model_type": iso_bundle["model_type"],
                "dataset_name": iso_bundle["dataset_name"],
                "artifact_path": str(iso_path.name),
                "trained_at": iso_bundle["trained_at"],
                "limitations": iso_bundle["limitations"],
                "metrics": iso_metrics,
            },
        },
        "sample_flow_records": sample_flows,
    }
    save_evaluation_report(report, root / "evaluation" / "model_evaluation_report.json")
    save_evaluation_report(report, root / "models" / "evaluation_metrics.json")

    schema_file = root / "models" / "feature_schema.json"
    schema_file.write_text(
        json.dumps(
            {
                "dataset": "UNSW-NB15",
                "feature_count": len(rf_bundle.get("feature_schema") or []),
                "features": rf_bundle.get("feature_schema") or [],
                "excluded_leakage_columns": ["id", "label", "attack_cat"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    metadata_file = root / "models" / "model_metadata.json"
    metadata_file.write_text(
        json.dumps(
            {
                "trusted_origin": "CyberSentinel AI ML Training Pipeline",
                "dataset": "UNSW-NB15",
                "models": [
                    {
                        "name": rf_bundle["model_name"],
                        "version": rf_bundle["version"],
                        "algorithm": rf_bundle["algorithm"],
                        "model_type": rf_bundle["model_type"],
                        "artifact_file": rf_path.name,
                        "random_seed": rf_bundle.get("random_seed", 42),
                        "trained_at": rf_bundle["trained_at"],
                        "selected_hyperparameters": rf_metrics.get("selected_hyperparameters"),
                        "limitations": rf_bundle["limitations"],
                    },
                    {
                        "name": iso_bundle["model_name"],
                        "version": iso_bundle["version"],
                        "algorithm": iso_bundle["algorithm"],
                        "model_type": iso_bundle["model_type"],
                        "artifact_file": iso_path.name,
                        "random_seed": iso_bundle.get("random_seed", 42),
                        "trained_at": iso_bundle["trained_at"],
                        "selected_hyperparameters": iso_metrics.get("selected_hyperparameters"),
                        "limitations": iso_bundle["limitations"],
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return report


def main() -> int:
    try:
        report = evaluate_serialized_models()
    except (DatasetNotAvailableError, FileNotFoundError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "random_forest_metrics": {
                    k: v
                    for k, v in report["models"]["random_forest"]["metrics"].items()
                    if k != "roc_curve"
                },
                "isolation_forest_metrics": {
                    k: v
                    for k, v in report["models"]["isolation_forest"]["metrics"].items()
                    if k != "roc_curve"
                },
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
