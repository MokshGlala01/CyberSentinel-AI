"""Preprocessing package for CyberSentinel AI UNSW-NB15 ML pipelines."""

from ml.preprocessing.dataset_loader import (
    DatasetNotAvailableError,
    DatasetSplit,
    load_unsw_nb15,
)
from ml.preprocessing.eda import run_eda
from ml.preprocessing.pipeline import (
    build_preprocessing_pipeline,
    extract_transformed_feature_names,
)
from ml.preprocessing.schema import (
    ALL_FEATURES,
    ATTACK_CAT_COLUMN,
    CATEGORICAL_FEATURES,
    FEATURE_SCHEMA_SPEC,
    LABEL_COLUMN,
    NUMERIC_FEATURES,
    FeatureSchemaError,
    validate_and_align_features,
)

__all__ = [
    "ALL_FEATURES",
    "ATTACK_CAT_COLUMN",
    "CATEGORICAL_FEATURES",
    "DatasetNotAvailableError",
    "DatasetSplit",
    "FEATURE_SCHEMA_SPEC",
    "FeatureSchemaError",
    "LABEL_COLUMN",
    "NUMERIC_FEATURES",
    "build_preprocessing_pipeline",
    "extract_transformed_feature_names",
    "load_unsw_nb15",
    "run_eda",
    "validate_and_align_features",
]
