"""CLI entry point to train and serialize the Isolation Forest UNSW-NB15 anomaly detector."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ml.preprocessing.dataset_loader import DatasetNotAvailableError, load_unsw_nb15  # noqa: E402
from ml.preprocessing.eda import run_eda  # noqa: E402
from ml.training.isolation_forest_pipeline import train_isolation_forest_pipeline  # noqa: E402


def main() -> int:
    ml_root = Path(__file__).resolve().parent
    try:
        split = load_unsw_nb15(ml_root / "datasets")
    except DatasetNotAvailableError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    run_eda(split, output_path=ml_root / "evaluation" / "eda_summary.json")
    summary = train_isolation_forest_pipeline(
        split,
        model_output_path=ml_root / "models" / "isolation_forest_unsw_nb15_v1.joblib",
        report_output_path=ml_root / "evaluation" / "isolation_forest_metrics.json",
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
