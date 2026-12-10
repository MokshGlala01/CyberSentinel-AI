"""Verify Phase 1 ML package imports and baseline detector contract."""

import pandas as pd

from src.anomaly_detector import BaselineAnomalyDetector


def test_baseline_detector_fit_and_predict() -> None:
    """Verify IsolationForest wrapper trains and predicts on synthetic telemetry."""
    training_df = pd.DataFrame(
        {
            "bytes_in": [120.0, 130.0, 125.0, 140.0, 135.0, 128.0, 132.0, 129.0],
            "bytes_out": [45.0, 50.0, 48.0, 52.0, 49.0, 47.0, 51.0, 46.0],
            "failed_logins": [0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0],
        }
    )

    detector = BaselineAnomalyDetector(contamination=0.1, random_state=42)
    detector.fit(training_df)

    sample_df = pd.DataFrame(
        {
            "bytes_in": [130.0, 9500.0],
            "bytes_out": [48.0, 8200.0],
            "failed_logins": [0.0, 45.0],
        }
    )
    results = detector.predict(sample_df)

    assert len(results) == 2
    assert results[0].is_anomaly is False
    assert results[1].is_anomaly is True
