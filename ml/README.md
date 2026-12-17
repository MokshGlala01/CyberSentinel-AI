# CyberSentinel AI — ML Engine (`ml/`)

Machine learning threat-detection module built with **Scikit-learn**, **Pandas**, **NumPy**, **PyArrow**, and **Joblib** for supervised network intrusion classification (**Random Forest**) and unsupervised anomaly detection (**Isolation Forest**).

## 1. Directory Layout

```text
ml/
├── datasets/                  # Place UNSW_NB15_training-set & testing-set (.parquet or .csv)
├── preprocessing/             # Schema validator, dataset loader, EDA, leak-free pipelines
├── training/                  # Random Forest & Isolation Forest pipelines (seed = 42)
├── evaluation/                # Metrics calculators, EDA JSON, model evaluation report JSON
├── models/                    # Serialized Joblib pipelines (excluded from Git via .gitignore)
├── tests/                     # Automated Pytest suite for schema, leakage guard, and models
├── train_random_forest.py     # CLI entry point for supervised classifier training
├── train_isolation_forest.py  # CLI entry point for unsupervised anomaly detector training
└── evaluate.py                # CLI evaluator outputting confusion matrix, ROC-AUC, & distributions
```

## 2. Dataset Preparation (UNSW-NB15)

1. Download the official **UNSW-NB15** training and testing splits (`.parquet` or `.csv`) and place them inside `ml/datasets/`:
   - `ml/datasets/UNSW_NB15_training-set.parquet` (or `.csv`)
   - `ml/datasets/UNSW_NB15_testing-set.parquet` (or `.csv`)
2. All 34 input features (`proto`, `service`, `state`, and 31 numeric flow attributes) are validated strictly prior to inference. Missing datasets raise `DatasetNotAvailableError`—synthetic training metrics are never fabricated.

## 3. Training & Evaluation Commands

Run from the repository root (`CyberSentinel-AI/`):

```powershell
# 1. Install ML dependencies (includes pyarrow for Parquet support)
ml\.venv\Scripts\python.exe -m pip install -r ml\requirements.txt

# 2. Train & serialize Random Forest supervised classifier (leak-free CV on train split)
ml\.venv\Scripts\python.exe ml\train_random_forest.py

# 3. Train & serialize Isolation Forest anomaly detector (fit strictly on Normal baseline traffic)
ml\.venv\Scripts\python.exe ml\train_isolation_forest.py

# 4. Run full held-out test evaluation & regenerate ml/evaluation/model_evaluation_report.json
ml\.venv\Scripts\python.exe ml\evaluate.py

# 5. Run ML automated unit tests & linter
cd ml
.\.venv\Scripts\pytest.exe -v
.\.venv\Scripts\ruff.exe check .
```
