"""Configuration for the CyberSentinel AI ML engine."""

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class MLConfig:
    """Immutable ML pipeline configuration."""

    model_dir: Path = Path(os.getenv("ML_MODEL_DIR", "./artifacts"))
    data_dir: Path = Path(os.getenv("ML_DATA_DIR", "./data"))
    anomaly_threshold: float = float(os.getenv("ML_ANOMALY_THRESHOLD", "0.75"))
    random_seed: int = int(os.getenv("ML_RANDOM_SEED", "42"))
