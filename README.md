# AI Cyber Threat & Data Intelligence Platform

A full-stack defensive cybersecurity platform for security log monitoring, rule-based and machine learning threat detection, Pandas/Plotly data intelligence, Claude AI threat analysis, Voyage AI + MongoDB Atlas Vector Search RAG, controlled LangChain investigation workflows, incident management, and downloadable PDF reporting.

## Implemented Modules

- **FastAPI Backend (`backend/app/main.py`)**: Lifespan-managed MongoDB Atlas connectivity, startup index creation, CORS, sliding-window rate limiting, HTTP security headers, and `/health` + `/health/ready` probes.
- **Authentication & RBAC (`backend/app/core/`, `backend/app/api/auth.py`, `users.py`)**: Argon2id password hashing (`pwdlib`), PyJWT bearer tokens, and `admin` / `analyst` / `viewer` roles verified against live MongoDB records.
- **Security Log Ingestion (`backend/app/ingestion/`, `backend/app/api/logs.py`)**: Strict CSV/JSON parsing, deterministic field alias normalization, 10 MB / 1,000-record limits without silent truncation, `security_logs` bulk storage, and paginated log explorer queries.
- **Threat Detection Engine (`backend/app/detection/`, `backend/app/api/threats.py`)**: Time-windowed rules (brute force, suspicious IP activity, frequency spikes, SQLi indicators, auth patterns, HTTP error bursts), Scikit-learn `IsolationForest` with `joblib` persistence & explainability, event correlation, 0–100 risk scoring, and SHA-256 fingerprint deduplication in `threat_events`.
- **Data Intelligence & Analytics (`backend/app/analytics/`, `backend/app/api/analytics.py`)**: Real-time Pandas & NumPy aggregations returning Plotly-compatible `{data, layout}` payloads.
- **Claude AI Security Assistant (`backend/app/llm/`, `backend/app/api/assistant.py`)**: Official Anthropic SDK integration separating observed evidence from AI hypotheses with persistent conversation history.
- **RAG Knowledge Base (`backend/app/rag/`, `backend/app/api/rag.py`)**: PDF (`pypdf`) & text/markdown ingestion, chunking, Voyage AI embeddings (`voyageai`), and MongoDB Atlas `$vectorSearch` retrieval with source citations and ungrounded-answer refusal.
- **AI Investigation Agent (`backend/app/agents/`, `backend/app/api/agents.py`)**: LangChain + Claude workflow using controlled read-only tools with mandatory human approval for all proposed defensive actions.
- **Incident Management & PDF Reports (`backend/app/incidents/`, `backend/app/reports/`, `backend/app/api/incidents.py`)**: Manual & threat-promoted incidents, notes, timelines, immutable audit history, and ReportLab PDF downloads.
- **React Frontend (`frontend/`)**: Responsive light-theme cybersecurity SaaS dashboard with 13 connected views and interactive Plotly charts.

## Quick Start (Local Development)

### 1. Environment Configuration
Copy `.env.example` to `.env` at the repository root and configure your local values (never commit `.env`):
- `MONGODB_URI`, `MONGODB_DB_NAME`
- `JWT_SECRET_KEY` (generate via `python -c "import secrets; print(secrets.token_urlsafe(32))"`)
- `ANTHROPIC_API_KEY` (required for Claude Assistant & AI Investigation Agent)
- `VOYAGE_API_KEY` (required for RAG Knowledge Base embeddings & queries)

For RAG semantic search, configure the MongoDB Atlas Vector Search index as documented in [atlas_vector_search.md](docs/atlas_vector_search.md).

### 2. Run Backend (`.venv`)
```powershell
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```

### 3. Run Frontend
```powershell
cd frontend
npm install
npm run dev
```

### 4. Run Tests & Production Build
```powershell
# Backend test suite
.\.venv\Scripts\python.exe -m pytest -v backend\tests

# Frontend production build
npm.cmd run build --prefix frontend
```

## Documentation Index
- [Architecture Overview](docs/architecture.md)
- [API Reference](docs/api_reference.md)
- [MongoDB Atlas Vector Search Setup](docs/atlas_vector_search.md)
- [AWS Deployment Readiness Guide](docs/aws_deployment.md)
- [Environment Template](.env.example)
