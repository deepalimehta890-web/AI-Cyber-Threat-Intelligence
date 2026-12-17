# Platform Architecture

## High-Level System Architecture

1. **Presentation Layer (`frontend/`)**:
   - React + Vite single-page dashboard using light-theme cybersecurity SaaS styling (`frontend/src/styles/theme.css`).
   - Interactive Plotly visualizations (`PlotlyChart.jsx`) fed directly by backend Pandas/NumPy analytics payloads.
   - JWT bearer session management (`AuthProvider`) with RBAC-aware routes (`ProtectedRoute`).

2. **API & Security Layer (`backend/app/api/`, `backend/app/core/`)**:
   - FastAPI (`app/main.py`) with lifespan-managed MongoDB Atlas connectivity and startup index creation.
   - Argon2id password hashing (`pwdlib`) and PyJWT access tokens (`app/core/security.py`).
   - Database-authoritative RBAC (`admin`, `analyst`, `viewer`) via `app/core/dependencies.py`.
   - `SecurityAndRateLimitMiddleware` (`app/core/rate_limit.py`) adding HTTP security headers and sliding-window rate limits, plus strict CORS origins from `CORS_ORIGINS`.

3. **Ingestion Pipeline (`backend/app/ingestion/`, `backend/app/services/log_ingestion_service.py`)**:
   - `SecurityLogParser`: Strict CSV and JSON decoding/parsing without mutating raw values.
   - `SecurityLogProcessor`: Deterministic alias mapping, UTC timestamp & IPv4/IPv6 validation, `raw_event` & `metadata` retention.
   - `LogIngestionValidator`: 10 MB upload limit, 1,000 record limit without silent truncation, partial/invalid batch error reporting.
   - `SecurityLogRepository`: Bulk insertion into `security_logs` and paginated query support.

4. **Threat Detection & Correlation (`backend/app/detection/`)**:
   - `RuleBasedDetector`: Time-windowed rules for brute force, suspicious IPs, request frequency spikes, SQL injection indicators, suspicious authentication patterns, and HTTP error bursts.
   - `AnomalyDetectionEngine`: 10-feature engineering + `StandardScaler` + Scikit-learn `IsolationForest` with `joblib` persistence, explainable feature z-scores, and synthetic dataset evaluation.
   - `correlate_threat_events`: Multi-signal correlation and SHA-256 fingerprint deduplication into `threat_events`.

5. **Data Intelligence & Analytics (`backend/app/analytics/`)**:
   - `AnalyticsEngine`: Pandas & NumPy aggregation over actual `security_logs` and `threat_events` records returning Plotly `{data, layout}` structures.

6. **AI Assistant, RAG & Investigation Agent (`backend/app/llm/`, `backend/app/rag/`, `backend/app/agents/`)**:
   - `ClaudeAssistantService`: Official Anthropic SDK integration with sanitized context and persistent `ai_conversations` history.
   - `RagKnowledgeService`: PDF (`pypdf`) and text/markdown extraction, chunking, Voyage AI embeddings (`voyageai`), and MongoDB Atlas `$vectorSearch` over `knowledge_chunks` with source citations and ungrounded-answer refusal.
   - `InvestigationAgentService`: LangChain + `ChatAnthropic` bound to read-only tools (`lookup_threat_or_incident`, `fetch_related_security_logs`, `correlate_suspicious_activity`, `search_knowledge_base`) outputting structured reports with mandatory human approval.

7. **Incident Management & PDF Reporting (`backend/app/incidents/`, `backend/app/reports/`)**:
   - `IncidentRepository`: Incident creation (manual or from threats), status/severity/priority/owner updates, notes, timelines, and immutable audit history in `incidents`.
   - `generate_incident_pdf_report`: ReportLab PDF generation combining summary, threats, log evidence, AI investigations, and timelines.
