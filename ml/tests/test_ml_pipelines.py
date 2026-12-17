"""Tests for UNSW-NB15 schema validation, preprocessing guards, and ML training."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest
from ml.preprocessing.dataset_loader import DatasetNotAvailableError, DatasetSplit, load_unsw_nb15
from ml.preprocessing.pipeline import build_preprocessing_pipeline
from ml.preprocessing.schema import (
    ALL_FEATURES,
    FeatureSchemaError,
    validate_and_align_features,
)
from ml.training.isolation_forest_pipeline import train_isolation_forest_pipeline
from ml.training.random_forest_pipeline import train_random_forest_pipeline


def _make_sample_flow_row(is_attack: bool = False, seed_offset: int = 0) -> dict[str, object]:
    return {
        "proto": "tcp",
        "service": "http" if not is_attack else "-",
        "state": "FIN" if not is_attack else "INT",
        "dur": 0.12 + seed_offset * 0.01 if not is_attack else 0.0005 + seed_offset * 0.0001,
        "spkts": 12 if not is_attack else 2,
        "dpkts": 10 if not is_attack else 0,
        "sbytes": 1680 + seed_offset * 10 if not is_attack else 114,
        "dbytes": 10168 + seed_offset * 20 if not is_attack else 0,
        "rate": 175.0 if not is_attack else 95000.0 + seed_offset * 100.0,
        "sload": 98000.0 if not is_attack else 912000.0,
        "dload": 620000.0 if not is_attack else 0.0,
        "sloss": 2 if not is_attack else 0,
        "dloss": 5 if not is_attack else 0,
        "sinpkt": 10.5 if not is_attack else 0.011,
        "dinpkt": 11.2 if not is_attack else 0.0,
        "sjit": 14.0 if not is_attack else 0.0,
        "djit": 18.0 if not is_attack else 0.0,
        "swin": 255 if not is_attack else 0,
        "stcpb": 1418618200 + seed_offset if not is_attack else 0,
        "dtcpb": 3829104100 + seed_offset if not is_attack else 0,
        "dwin": 255 if not is_attack else 0,
        "tcprtt": 0.004 if not is_attack else 0.0,
        "synack": 0.002 if not is_attack else 0.0,
        "ackdat": 0.002 if not is_attack else 0.0,
        "smean": 140 if not is_attack else 57,
        "dmean": 1016 if not is_attack else 0,
        "trans_depth": 1 if not is_attack else 0,
        "response_body_len": 4800 if not is_attack else 0,
        "ct_src_dport_ltm": 1 if not is_attack else 18,
        "ct_dst_sport_ltm": 1 if not is_attack else 12,
        "is_ftp_login": 0,
        "ct_ftp_cmd": 0,
        "ct_flw_http_mthd": 1 if not is_attack else 0,
        "is_sm_ips_ports": 0,
    }


def test_schema_validation_rejects_missing_and_invalid_features() -> None:
    valid_df = pd.DataFrame([_make_sample_flow_row(False), _make_sample_flow_row(True)])
    aligned = validate_and_align_features(valid_df)
    assert list(aligned.columns) == ALL_FEATURES
    assert aligned.shape == (2, 34)

    with pytest.raises(FeatureSchemaError, match="Missing required UNSW-NB15"):
        validate_and_align_features(valid_df.drop(columns=["dur"]))

    neg_df = valid_df.copy()
    neg_df.loc[0, "sbytes"] = -5.0
    with pytest.raises(FeatureSchemaError, match="negative values"):
        validate_and_align_features(neg_df)

    extra_df = valid_df.copy()
    extra_df["raw_syslog_msg"] = "unexpected"
    with pytest.raises(FeatureSchemaError, match="Unsupported columns"):
        validate_and_align_features(extra_df)


def test_missing_dataset_raises_explicit_error_without_fabrication(tmp_path: Path) -> None:
    with pytest.raises(DatasetNotAvailableError):
        load_unsw_nb15(tmp_path)


def test_preprocessing_fits_strictly_on_training_data() -> None:
    train_rows = [_make_sample_flow_row(False, i) for i in range(6)]
    train_df = pd.DataFrame(train_rows)
    train_df["dur"] = [1.0, 1.0, 1.0, 1.0, 1.0, 1.0]

    test_df = pd.DataFrame([_make_sample_flow_row(False, 99)])
    test_df.loc[0, "dur"] = np.nan

    pipe = build_preprocessing_pipeline()
    pipe.fit(train_df)

    # Confirm median imputer statistics came purely from train_df (1.0) even when test_df is NaN
    num_imputer = pipe.named_steps["preprocessor"].named_transformers_["num"].named_steps["imputer"]
    dur_idx = list(train_df.select_dtypes(include=[np.number]).columns)
    assert len(dur_idx) > 0
    assert float(num_imputer.statistics_[0]) == pytest.approx(1.0)
    transformed = pipe.transform(test_df)
    assert np.isfinite(transformed).all()


def test_end_to_end_training_serialization_and_reload(tmp_path: Path) -> None:
    train_x = pd.DataFrame(
        [_make_sample_flow_row(False, i) for i in range(24)]
        + [_make_sample_flow_row(True, i) for i in range(24)]
    )
    train_y = pd.Series([0] * 24 + [1] * 24)
    test_x = pd.DataFrame(
        [_make_sample_flow_row(False, i + 50) for i in range(10)]
        + [_make_sample_flow_row(True, i + 50) for i in range(10)]
    )
    test_y = pd.Series([0] * 10 + [1] * 10)

    split = DatasetSplit(
        X_train=train_x,
        y_train=train_y,
        attack_cat_train=pd.Series(["Normal"] * 24 + ["Generic"] * 24),
        X_test=test_x,
        y_test=test_y,
        attack_cat_test=pd.Series(["Normal"] * 10 + ["Generic"] * 10),
        cleaning_stats={"train_retained_rows": 48, "test_retained_rows": 20},
    )

    rf_path = tmp_path / "rf.joblib"
    iso_path = tmp_path / "iso.joblib"

    rf_summary = train_random_forest_pipeline(split, model_output_path=rf_path)
    iso_summary = train_isolation_forest_pipeline(split, model_output_path=iso_path)

    assert rf_path.is_file()
    assert iso_path.is_file()
    assert 0.0 <= rf_summary["metrics"]["accuracy"] <= 1.0
    assert 0.0 <= iso_summary["metrics"]["roc_auc"] <= 1.0

    rf_bundle = joblib.load(rf_path)
    preds = rf_bundle["pipeline"].predict(test_x)
    assert len(preds) == 20
