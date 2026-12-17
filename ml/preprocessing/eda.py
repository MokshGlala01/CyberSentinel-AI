"""Exploratory data analysis (EDA) generator for UNSW-NB15 datasets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from ml.preprocessing.dataset_loader import DatasetSplit
from ml.preprocessing.schema import CATEGORICAL_FEATURES, NUMERIC_FEATURES


def run_eda(split: DatasetSplit, output_path: Path | str | None = None) -> Dict[str, Any]:
    """Compute genuine exploratory statistics across the UNSW-NB15 splits."""
    top_categories: Dict[str, Dict[str, int]] = {}
    for col in CATEGORICAL_FEATURES:
        counts = split.X_train[col].value_counts().head(8).to_dict()
        top_categories[col] = {str(k): int(v) for k, v in counts.items()}

    key_numeric_cols = ["dur", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sload", "dload"]
    numeric_summary: Dict[str, Dict[str, float]] = {}
    for col in key_numeric_cols:
        if col in split.X_train.columns:
            desc = split.X_train[col].describe(percentiles=[0.5, 0.95])
            numeric_summary[col] = {
                "mean": round(float(desc.get("mean", 0.0)), 4),
                "std": round(float(desc.get("std", 0.0)), 4),
                "p50": round(float(desc.get("50%", 0.0)), 4),
                "p95": round(float(desc.get("95%", 0.0)), 4),
                "max": round(float(desc.get("max", 0.0)), 4),
            }

    train_label_counts = {str(k): int(v) for k, v in split.y_train.value_counts().to_dict().items()}
    test_label_counts = {str(k): int(v) for k, v in split.y_test.value_counts().to_dict().items()}
    attack_cat_dist = {
        str(k): int(v) for k, v in split.attack_cat_train.value_counts().to_dict().items()
    }

    summary: Dict[str, Any] = {
        "dataset_name": "UNSW-NB15",
        "feature_count": len(CATEGORICAL_FEATURES) + len(NUMERIC_FEATURES),
        "categorical_features": CATEGORICAL_FEATURES,
        "numeric_features": NUMERIC_FEATURES,
        "cleaning_stats": split.cleaning_stats,
        "train_label_distribution": train_label_counts,
        "test_label_distribution": test_label_counts,
        "attack_category_distribution_train": attack_cat_dist,
        "top_categorical_values_train": top_categories,
        "key_numeric_summary_train": numeric_summary,
    }

    if output_path is not None:
        out_file = Path(output_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    return summary
