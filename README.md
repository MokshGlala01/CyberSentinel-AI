<<<<<<< HEAD
# CyberSentinel AI

> **An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework.**  
> **Tagline:** *Detect. Investigate. Respond. Protect.*

---

## Architecture & Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | Next.js (App Router), React, TypeScript, Tailwind CSS, Shadcn UI, Motion, Recharts, Lucide React |
| **Backend** | Python 3.12+ (Docker targets Python 3.12), FastAPI, Pydantic v2, SQLAlchemy 2.x |
| **Database & Auth** | Supabase PostgreSQL, Supabase Auth (Phase 2) |
| **Machine Learning** | Scikit-learn, Pandas, NumPy (`ml/`) |
| **Automation (SOAR)** | n8n (`automation/`) |
| **Security Integrations** | Wazuh, Snort, Nmap, OWASP ZAP (`security-lab/`) |

---

## Monorepo Structure

```text
CyberSentinel-AI/
├── frontend/          # Next.js App Router SOC web application
├── backend/           # Modular FastAPI backend service (/api/v1/health)
├── ml/                # Scikit-learn / Pandas / NumPy anomaly detection engine
├── supabase/          # PostgreSQL DDL migrations & Supabase CLI config
├── automation/        # n8n SOAR playbooks and webhook templates
├── security-lab/      # Wazuh, Snort, Nmap, and OWASP ZAP integration configs
├── docs/              # Architecture, DB schema, and security integration docs
├── docker-compose.yml # Multi-service container orchestration
├── IMPLEMENTATION_PLAN.md
└── PROJECT_STATUS.md
```

---

## Prerequisites

- **Node.js** 20+ (LTS) and **npm** 10+
- **Python** 3.12+ (recommended 3.12 for parity with Docker images)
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
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

On **macOS / Linux**:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Verify the backend health endpoint:
- Health check: `http://localhost:8000/api/v1/health`
- Interactive Swagger docs: `http://localhost:8000/docs`

### 3. Run the Frontend (`frontend/`)

In a separate terminal:

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000` to view the CyberSentinel AI Phase 1 System Health Console and live `/api/v1/health` telemetry.

---

## Testing, Linting & Formatting

### Frontend (`frontend/`)

```bash
npm run lint          # ESLint check
npm run format:check  # Prettier formatting check
npm run typecheck     # TypeScript compiler check
npm run build         # Production Next.js build
```

### Backend (`backend/`)

```bash
pytest                # Run FastAPI & health endpoint unit tests
ruff check .          # Python linter
```

### Machine Learning (`ml/`)

```bash
cd ml
python -m venv .venv
# Activate .venv, then:
pip install -r requirements.txt
pytest                # Run ML baseline detector tests
ruff check .          # Python linter
```

---

## Docker Compose

Build and start the backend and frontend containers:

```bash
docker compose up --build
```

Include n8n automation profile (Phase 4+):

```bash
docker compose --profile automation up --build
```

---

## Documentation

- [Implementation Plan](IMPLEMENTATION_PLAN.md)
- [Project Status](PROJECT_STATUS.md)
- [System Architecture](docs/ARCHITECTURE.md)
- [Database Schema Plan](docs/DATABASE_SCHEMA.md)
- [Security Integrations Blueprint](docs/SECURITY_INTEGRATIONS.md)
=======
# CyberSentinel-AI
>>>>>>> f569cc85e89a1899c09d8ae261ff67f0a0051f27
