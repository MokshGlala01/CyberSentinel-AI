"""Leakage-free Scikit-learn ColumnTransformer preprocessing and feature selection."""

from __future__ import annotations

from typing import List

from ml.preprocessing.schema import CATEGORICAL_FEATURES, NUMERIC_FEATURES
from sklearn.compose import ColumnTransformer
from sklearn.feature_selection import SelectPercentile, VarianceThreshold, f_classif
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, RobustScaler


def build_preprocessing_pipeline(
    *,
    supervised_feature_percentile: int | None = None,
) -> Pipeline:
    """Create unfitted preprocessing + feature selection pipeline (fit ONLY on training split).

    - Numeric features: median imputation -> RobustScaler -> zero-variance removal
    - Categorical features: most-frequent imputation -> OneHotEncoder(handle_unknown='ignore')
    - Optional supervised feature selection (SelectPercentile f_classif) for Random Forest
    """
    numeric_transformer = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", RobustScaler()),
            ("var", VarianceThreshold(threshold=0.0)),
        ]
    )

    categorical_transformer = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            (
                "onehot",
                OneHotEncoder(
                    handle_unknown="ignore",
                    max_categories=20,
                    sparse_output=False,
                ),
            ),
        ]
    )

    column_transformer = ColumnTransformer(
        transformers=[
            ("num", numeric_transformer, NUMERIC_FEATURES),
            ("cat", categorical_transformer, CATEGORICAL_FEATURES),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )

    steps: list[tuple[str, object]] = [("preprocessor", column_transformer)]
    if supervised_feature_percentile is not None:
        steps.append(
            (
                "selector",
                SelectPercentile(score_func=f_classif, percentile=supervised_feature_percentile),
            )
        )

    return Pipeline(steps=steps)


def extract_transformed_feature_names(prep_pipeline: Pipeline) -> List[str]:
    """Recover aligned feature names after ColumnTransformer and optional feature selector."""
    ct: ColumnTransformer = prep_pipeline.named_steps["preprocessor"]
    names = list(ct.get_feature_names_out())
    if "selector" in prep_pipeline.named_steps:
        mask = prep_pipeline.named_steps["selector"].get_support()
        names = [name for name, keep in zip(names, mask) if keep]
    return [str(n) for n in names]
