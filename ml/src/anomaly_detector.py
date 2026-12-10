"""Phase 1 ML anomaly detection scaffold (full training & inference in Phase 3)."""

from dataclasses import dataclass
from typing import Sequence

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


@dataclass(frozen=True)
class AnomalyPrediction:
    """Structured prediction output for a single telemetry sample."""

    is_anomaly: bool
    score: float


class BaselineAnomalyDetector:
    """Lightweight Scikit-learn IsolationForest wrapper for Phase 3 readiness."""

    def __init__(self, contamination: float = 0.05, random_state: int = 42) -> None:
        self.model = IsolationForest(
            contamination=contamination,
            random_state=random_state,
        )
        self._is_fitted = False

    def fit(self, features: pd.DataFrame) -> "BaselineAnomalyDetector":
        """Fit the baseline IsolationForest model on numeric telemetry features."""
        if features.empty:
            raise ValueError("Training features DataFrame must not be empty.")
        self.model.fit(features.to_numpy(dtype=np.float64))
        self._is_fitted = True
        return self

    def predict(self, features: pd.DataFrame) -> Sequence[AnomalyPrediction]:
        """Predict anomaly labels (-1 -> anomaly) and decision scores."""
        if not self._is_fitted:
            raise RuntimeError("Model must be fitted before calling predict().")
        matrix = features.to_numpy(dtype=np.float64)
        labels = self.model.predict(matrix)
        scores = self.model.decision_function(matrix)
        return [
            AnomalyPrediction(is_anomaly=bool(label == -1), score=float(score))
            for label, score in zip(labels, scores)
        ]
