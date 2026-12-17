"""Canonical UNSW-NB15 feature schema and strict inference validation."""

from __future__ import annotations

from typing import Any, Dict, List

import numpy as np
import pandas as pd

RANDOM_SEED = 42

CATEGORICAL_FEATURES: List[str] = [
    "proto",
    "service",
    "state",
]

NUMERIC_FEATURES: List[str] = [
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sload",
    "dload",
    "sloss",
    "dloss",
    "sinpkt",
    "dinpkt",
    "sjit",
    "djit",
    "swin",
    "stcpb",
    "dtcpb",
    "dwin",
    "tcprtt",
    "synack",
    "ackdat",
    "smean",
    "dmean",
    "trans_depth",
    "response_body_len",
    "ct_src_dport_ltm",
    "ct_dst_sport_ltm",
    "is_ftp_login",
    "ct_ftp_cmd",
    "ct_flw_http_mthd",
    "is_sm_ips_ports",
]

ALL_FEATURES: List[str] = [*CATEGORICAL_FEATURES, *NUMERIC_FEATURES]
LABEL_COLUMN = "label"
ATTACK_CAT_COLUMN = "attack_cat"
NON_FEATURE_COLUMNS = {"id", LABEL_COLUMN, ATTACK_CAT_COLUMN}

FEATURE_SCHEMA_SPEC: List[Dict[str, str]] = [
    *[
        {"name": col, "dtype": "string", "kind": "categorical", "required": "true"}
        for col in CATEGORICAL_FEATURES
    ],
    *[
        {"name": col, "dtype": "float64", "kind": "numeric", "required": "true"}
        for col in NUMERIC_FEATURES
    ],
]


class FeatureSchemaError(ValueError):
    """Raised when input records violate the exact UNSW-NB15 training feature schema."""


def validate_and_align_features(
    df: pd.DataFrame, *, allow_extra_target_cols: bool = False
) -> pd.DataFrame:
    """Validate required UNSW-NB15 columns and return aligned DataFrame with strict types."""
    if df.empty:
        raise FeatureSchemaError("Input dataset must contain at least one network flow record.")

    missing = [col for col in ALL_FEATURES if col not in df.columns]
    if missing:
        raise FeatureSchemaError(
            f"Missing required UNSW-NB15 flow features ({len(missing)}): {', '.join(missing[:10])}"
        )

    allowed = set(ALL_FEATURES)
    if allow_extra_target_cols:
        allowed |= NON_FEATURE_COLUMNS

    unexpected = [str(col) for col in df.columns if str(col) not in allowed]
    if unexpected:
        raise FeatureSchemaError(f"Unsupported columns in flow input: {', '.join(unexpected[:10])}")

    aligned = df[ALL_FEATURES].copy()

    for col in CATEGORICAL_FEATURES:
        series = aligned[col].astype("string").fillna("").str.strip()
        if (series == "").any():
            raise FeatureSchemaError(f"Categorical feature '{col}' contains empty or null values.")
        aligned[col] = series.astype(str)

    for col in NUMERIC_FEATURES:
        raw_series = aligned[col]
        if raw_series.isna().any():
            raise FeatureSchemaError(f"Numeric feature '{col}' contains missing/null values.")
        try:
            numeric_series = pd.to_numeric(raw_series, errors="raise").astype(np.float64)
        except (TypeError, ValueError) as exc:
            raise FeatureSchemaError(
                f"Numeric feature '{col}' contains non-numeric values: {exc}"
            ) from exc

        values = numeric_series.to_numpy(dtype=np.float64)
        if not np.isfinite(values).all():
            raise FeatureSchemaError(f"Numeric feature '{col}' contains NaN or infinite values.")
        if (values < 0).any():
            raise FeatureSchemaError(
                f"Numeric feature '{col}' contains negative values not valid for flow telemetry."
            )
        aligned[col] = numeric_series

    return aligned


def record_dict_to_dataframe(records: List[Dict[str, Any]]) -> pd.DataFrame:
    """Convert raw flow JSON dictionaries into a schema-validated DataFrame."""
    if not records:
        raise FeatureSchemaError("At least one network flow feature record is required.")
    return validate_and_align_features(pd.DataFrame.from_records(records))
