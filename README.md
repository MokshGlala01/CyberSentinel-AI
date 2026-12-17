# CyberSentinel AI

> **An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework.**  
> **Tagline:** *Detect. Investigate. Respond. Protect.*

---

## Architecture & Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | Next.js 16 (App Router), React, TypeScript, Tailwind CSS, Shadcn UI, Motion, Recharts, Lucide React |
| **Backend** | Python 3.12+ (Docker targets Python 3.12), FastAPI, Pydantic v2, SQLAlchemy 2.x, ReportLab |
| **Database & Auth** | Supabase PostgreSQL (RLS + Realtime + Private Storage), Supabase Auth (JWT + RBAC) |
| **Machine Learning** | Scikit-learn (`RandomForestClassifier` & `IsolationForest`), Pandas, NumPy, PyArrow, Joblib (`ml/`) |
| **Security Integrations** | Wazuh SIEM/Indexer, Snort IDS (active); Nmap, OWASP ZAP & n8n SOAR (planned Phase 9+) |

---

## Monorepo Structure

```text
CyberSentinel-AI/
├── frontend/          # Next.js App Router SOC & Forensics console
├── backend/           # Modular FastAPI service (/api/v1/*)
├── ml/                # UNSW-NB15 preprocessing, RF & IF training, evaluation & schemas
├── supabase/          # PostgreSQL DDL migrations (001–011), RLS, triggers & seed.sql
├── automation/        # n8n SOAR playbooks and webhook templates
├── security-lab/      # Wazuh/Snort sample logs, VirtualBox lab configs & scanner templates
├── docs/              # Architecture, DB schema, Supabase setup & security integration docs
├── docker-compose.yml # Multi-service container orchestration
├── IMPLEMENTATION_PLAN.md
└── PROJECT_STATUS.md
```

---

## Prerequisites

- **Node.js** 20+ (LTS) and **npm** 10+
- **Python** 3.12+
- **Git**
- **Docker Desktop** (optional, for containerized execution)

---

## Quick Start (Local Development)

### 1. Environment Configuration

Copy the environment templates as needed (never commit `.env` files):

```bash
cp .env.example .env
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env.local
```

### 2. Run the Backend (`backend/`)

On **Windows (PowerShell)**:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

On **macOS / Linux**:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Verify the backend health & OpenAPI endpoints:
- Health check: `http://127.0.0.1:8000/api/v1/health`
- Interactive Swagger docs: `http://127.0.0.1:8000/docs`

### 3. Run the Frontend (`frontend/`)

In a separate terminal:

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000` (or `http://localhost:3000/demo` for Demo Mode).

### 4. Train & Evaluate ML Models (`ml/`)

Place `UNSW_NB15_training-set` and `UNSW_NB15_testing-set` (`.parquet` or `.csv`) in `ml/datasets/`, then run from the project root:

```powershell
ml\.venv\Scripts\python.exe -m pip install -r ml\requirements.txt
ml\.venv\Scripts\python.exe ml\train_random_forest.py
ml\.venv\Scripts\python.exe ml\train_isolation_forest.py
ml\.venv\Scripts\python.exe ml\evaluate.py
```

---

## Testing, Linting & Formatting

```powershell
# Frontend (from frontend/)
npm run format:check
npm run lint
npm run typecheck
npm run build

# Backend (from backend/)
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\ruff.exe check .

# ML Engine (from ml/)
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\ruff.exe check .
```

---

## Documentation

- [Implementation Plan](IMPLEMENTATION_PLAN.md)
- [Project Status](PROJECT_STATUS.md)
- [System Architecture](docs/ARCHITECTURE.md)
- [Database Schema & ER Diagram](docs/DATABASE_SCHEMA.md)
- [Supabase Setup Guide](docs/SUPABASE_SETUP.md)
- [Security Integrations & VirtualBox Lab](docs/SECURITY_INTEGRATIONS.md)
