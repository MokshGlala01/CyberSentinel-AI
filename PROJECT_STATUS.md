# CyberSentinel AI — Project Status

**Current Phase:** Phase 8 — Machine Learning-Based Threat Detection (**Complete**)  
**Last Updated:** 2026-12-17  
**Next Milestone:** Phase 9 — Active Reconnaissance (Nmap / OWASP ZAP) & n8n SOAR Automation

---

## 1. Completed Phases Summary

- **Phase 1 *(Complete)*:** Monorepo initialization, Next.js + FastAPI `/api/v1/health`, ML scaffold, Dockerfiles, `.gitignore`, lockfiles (`d0d8132`).
- **Phase 2 *(Complete)*:** Enterprise UI/UX, 25 routes, 3D threat globe, dark/light themes, collapsible sidebar, command palette, Recharts visualizations (`1d055f6`).
- **Phase 3 *(Complete)*:** Modular 25-table Supabase PostgreSQL migrations (`001`–`006`), `seed.sql`, RLS, private storage buckets, Realtime, JWT/RBAC (`8f0a776`).
- **Phase 4 *(Complete)*:** Modular FastAPI backend, multi-format SIEM ingestion adapters, `007_siem_event_normalization.sql`, isolated 220-event synthetic dataset, API-driven dashboard & SIEM explorer (`a52364f`).
- **Phase 5 *(Complete)*:** Configurable rule-based correlation engine, 6-stage incident response lifecycle (`New -> Triaged -> Investigating -> Containment Proposed -> Resolved -> Closed`), 4 simulated-by-default defensive playbooks with human approval gates, and completed SOC UI wiring (`a3d71fe`, `2179906`).
- **Phase 6 *(Complete)*:** Digital forensics cases (`009_digital_forensics_cases.sql`), SHA-256 tamper-evident custody hash chaining, private evidence vault, timeline reconstruction, ReportLab PDF forensic reports, and `/dashboard/forensics` + `/dashboard/evidence` workflows (`a6d1881`).
- **Phase 7 *(Complete)*:** Wazuh Indexer (`:9200`) & Server API (`:55000`) connectors with strict TLS/CA verification, Snort IDS ingestion & priority mapping, offline sample fallbacks, Network Monitoring & observed topology UI, and isolated VirtualBox lab hardening guide (`67e8d58`).

---

## 2. Phase 8 Deliverables Checklist *(Complete)*

| Task | Status | Notes |
| :--- | :--- | :--- |
| UNSW-NB15 Preprocessing & Leak-Free Pipelines (`ml/preprocessing/`) | Complete | Added schema validator (`34` UNSW-NB15 features), Parquet/CSV dataset loader, EDA summary (`eda_summary.json`), train-only imputation/scaling/encoding (`RobustScaler`, `OneHotEncoder`, `VarianceThreshold`, `SelectPercentile`) |
| Supervised Random Forest (`ml/train_random_forest.py`) | Complete | Tuned via train-only stratified split (`seed=42`); achieved **85.50% accuracy**, **0.9779 ROC-AUC**, **0.8814 F1** across `82,332` held-out UNSW-NB15 test flows (`8.56s` train time) |
| Unsupervised Isolation Forest (`ml/train_isolation_forest.py`) | Complete | Fit strictly on Normal baseline traffic (`seed=42`); achieved **73.13% accuracy**, **0.7863 ROC-AUC**, **0.7431 F1** with empirical score calibration (`[0, 1]`) & score histogram (`1.89s` train time) |
| Held-Out Model Evaluation (`ml/evaluate.py`, `ml/evaluation/`) | Complete | Computes Accuracy, Precision, Recall, F1, Confusion Matrix, ROC-AUC, ROC curve points, FPR, feature importance, training duration, and anomaly score distribution into `model_evaluation_report.json` |
| ML Migration, Service & REST APIs (`011_ml_threat_detection.sql`, `ml.py`) | Complete | Added `/api/v1/ml/models`, `/ml/metrics`, `/ml/predict`, `/ml/predict-csv`, `/ml/anomaly`, `/ml/evaluate-siem-event/{id}`, and `/ml/predictions`; rejects missing/incompatible features cleanly and records raw Wazuh/Snort events as `Not Evaluated` |
| AI Detection Dashboard (`/dashboard/ai-detection`) | Complete | Displays available models/versions/datasets, real evaluation metrics, confusion matrix, ROC curve, top feature importance, anomaly score histogram, compatible CSV batch upload, prediction audit log, and model limitations |
| Automated Tests & Live Browser QA Verification | Complete | ML `pytest` (`5 passed`), Backend `pytest` (`19 passed`), Ruff lint (`0` errors across `ml/` & `backend/`), ESLint/TypeScript/`next build`, and Swagger + desktop/mobile Playwright QA |

---

## 3. Verification & Environment Notes

- **ML Package Tests & Lint (`ml/`):** `pytest -v` (`5 passed` in `test_ml_pipelines.py` & `test_ml_scaffold.py`), `ruff check .` (`All checks passed!`).
- **Backend Tests & Lint (`backend/`):** `pytest -v` (`19 passed`, including `test_phase8_ml.py`), `ruff check .` (`All checks passed!`).
- **Frontend Checks (`frontend/`):** `prettier --check .`, `npm run lint`, `npm run typecheck`, and `npm run build` exited `0`.
- **Serialized Model Storage:** Trained `.joblib` binaries inside `ml/models/` are excluded from Git via `.gitignore`; reproduce locally anytime with `ml\.venv\Scripts\python.exe ml\train_random_forest.py`, `ml\train_isolation_forest.py`, and `ml\evaluate.py`.

---

## 4. Execution Commands Reference

```powershell
# ML Training & Evaluation (from project root)
ml\.venv\Scripts\python.exe ml\train_random_forest.py
ml\.venv\Scripts\python.exe ml\train_isolation_forest.py
ml\.venv\Scripts\python.exe ml\evaluate.py
cd ml; .\.venv\Scripts\pytest.exe -v; .\.venv\Scripts\ruff.exe check .

# Terminal 1 — Backend (from backend/)
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\ruff.exe check .

# Terminal 2 — Frontend (from frontend/)
npm run dev
npm run format:check
npm run lint
npm run typecheck
npm run build
```
