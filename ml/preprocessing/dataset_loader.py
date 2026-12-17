"""Dataset loading, missing-value cleanup, and leakage-free split preparation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Tuple

import numpy as np
import pandas as pd
from ml.preprocessing.schema import (
    ALL_FEATURES,
    ATTACK_CAT_COLUMN,
    CATEGORICAL_FEATURES,
    LABEL_COLUMN,
    NUMERIC_FEATURES,
)


class DatasetNotAvailableError(FileNotFoundError):
    """Raised when official UNSW-NB15 dataset files are missing from ml/datasets/."""


@dataclass(frozen=True)
class DatasetSplit:
    """Cleaned UNSW-NB15 train/test split with raw hygiene diagnostics."""

    X_train: pd.DataFrame
    y_train: pd.Series
    attack_cat_train: pd.Series
    X_test: pd.DataFrame
    y_test: pd.Series
    attack_cat_test: pd.Series
    cleaning_stats: Dict[str, int]


def _resolve_split_file(datasets_dir: Path, stem: str) -> Path:
    parquet_path = datasets_dir / f"{stem}.parquet"
    csv_path = datasets_dir / f"{stem}.csv"
    if parquet_path.is_file():
        return parquet_path
    if csv_path.is_file():
        return csv_path
    raise DatasetNotAvailableError(
        f"UNSW-NB15 dataset split '{stem}' (.parquet or .csv) not found inside {datasets_dir}. "
        "Place UNSW_NB15_training-set and UNSW_NB15_testing-set files in ml/datasets/."
    )


def _read_tabular(path: Path) -> pd.DataFrame:
    if path.suffix.lower() == ".parquet":
        return pd.read_parquet(path)
    return pd.read_csv(path, low_memory=False)


def _clean_dataframe(
    raw_df: pd.DataFrame, *, deduplicate: bool
) -> Tuple[pd.DataFrame, Dict[str, int]]:
    df = raw_df.copy()
    initial_rows = len(df)
    if "id" in df.columns:
        df = df.drop(columns=["id"])

    required = set(ALL_FEATURES) | {LABEL_COLUMN}
    missing_cols = sorted(required - set(df.columns))
    if missing_cols:
        raise ValueError(f"Dataset missing required columns: {', '.join(missing_cols)}")

    # Cast categorical features cleanly (handling '-' as 'none' instead of dropping valid rows)
    missing_cat_cells = 0
    for col in CATEGORICAL_FEATURES:
        s = df[col].astype("string").str.strip()
        null_mask = s.isna() | (s == "")
        missing_cat_cells += int(null_mask.sum())
        df[col] = s.fillna("unknown").replace({"": "unknown", "-": "none"}).astype(str)

    # Coerce numeric columns cleanly and replace infinities with NaN for training-only imputation
    missing_num_cells = 0
    for col in NUMERIC_FEATURES:
        coerced = pd.to_numeric(df[col], errors="coerce").astype(np.float64)
        coerced = coerced.replace([np.inf, -np.inf], np.nan)
        missing_num_cells += int(coerced.isna().sum())
        df[col] = coerced

    df[LABEL_COLUMN] = pd.to_numeric(df[LABEL_COLUMN], errors="coerce").fillna(0).astype(np.int64)
    if ATTACK_CAT_COLUMN in df.columns:
        df[ATTACK_CAT_COLUMN] = (
            df[ATTACK_CAT_COLUMN].astype("string").fillna("Normal").str.strip().astype(str)
        )
    else:
        df[ATTACK_CAT_COLUMN] = np.where(df[LABEL_COLUMN] == 1, "Attack", "Normal")

    duplicates_removed = 0
    if deduplicate:
        before = len(df)
        df = df.drop_duplicates(subset=ALL_FEATURES + [LABEL_COLUMN], keep="first").reset_index(
            drop=True
        )
        duplicates_removed = before - len(df)

    stats = {
        "initial_rows": initial_rows,
        "retained_rows": len(df),
        "duplicates_removed": duplicates_removed,
        "missing_categorical_cells": missing_cat_cells,
        "missing_numeric_cells": missing_num_cells,
    }
    return df, stats


def load_unsw_nb15(
    datasets_dir: Path | str | None = None,
    *,
    deduplicate_train: bool = True,
    deduplicate_test: bool = False,
) -> DatasetSplit:
    """Load and normalize official UNSW-NB15 training and testing splits without leakage."""
    base_dir = (
        Path(datasets_dir) if datasets_dir else Path(__file__).resolve().parents[1] / "datasets"
    )
    train_path = _resolve_split_file(base_dir, "UNSW_NB15_training-set")
    test_path = _resolve_split_file(base_dir, "UNSW_NB15_testing-set")

    raw_train = _read_tabular(train_path)
    raw_test = _read_tabular(test_path)

    clean_train, train_stats = _clean_dataframe(raw_train, deduplicate=deduplicate_train)
    clean_test, test_stats = _clean_dataframe(raw_test, deduplicate=deduplicate_test)

    combined_stats = {
        "train_initial_rows": train_stats["initial_rows"],
        "train_retained_rows": train_stats["retained_rows"],
        "train_duplicates_removed": train_stats["duplicates_removed"],
        "train_missing_cells": (
            train_stats["missing_categorical_cells"] + train_stats["missing_numeric_cells"]
        ),
        "test_initial_rows": test_stats["initial_rows"],
        "test_retained_rows": test_stats["retained_rows"],
        "test_duplicates_removed": test_stats["duplicates_removed"],
        "test_missing_cells": (
            test_stats["missing_categorical_cells"] + test_stats["missing_numeric_cells"]
        ),
    }

    return DatasetSplit(
        X_train=clean_train[ALL_FEATURES].copy(),
        y_train=clean_train[LABEL_COLUMN].copy(),
        attack_cat_train=clean_train[ATTACK_CAT_COLUMN].copy(),
        X_test=clean_test[ALL_FEATURES].copy(),
        y_test=clean_test[LABEL_COLUMN].copy(),
        attack_cat_test=clean_test[ATTACK_CAT_COLUMN].copy(),
        cleaning_stats=combined_stats,
    )
