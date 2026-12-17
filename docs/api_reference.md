# API Reference

All protected routes require `Authorization: Bearer <access_token>`.

## Health & Readiness
- `GET /` — Platform title, status, version.
- `GET /health` — Liveness probe (`{"status": "healthy"}`).
- `GET /health/ready` — Readiness probe checking active MongoDB Atlas connectivity.

## Authentication & Users
- `POST /api/v1/auth/register` — Public registration (assigns `viewer` role).
- `POST /api/v1/auth/login` — Email/password login returning JWT bearer token.
- `GET /api/v1/auth/me` — Current authenticated user profile.
- `GET /api/v1/users` — List users (**Admin**).
- `GET /api/v1/users/{user_id}` — Get user by ID (**Admin**).
- `PATCH /api/v1/users/{user_id}/role` — Update user role (**Admin**).
- `PATCH /api/v1/users/{user_id}/status` — Activate/deactivate user (**Admin**).

## Security Logs
- `POST /api/v1/logs/upload` — Upload CSV/JSON log file (**Analyst / Admin**). Returns `201` (stored), `207` (partial), `400`/`413`/`415`/`422` on validation failures.
- `GET /api/v1/logs` — Paginated/filtered log explorer (`page`, `page_size`, `severity`, `source`, `event_type`, `source_ip`, `search`, `start_time`, `end_time`).

## Threat Detection & Management
- `GET /api/v1/threats` — Paginated threat listing (`severity`, `status`, `threat_type`, `detection_method`, `search`).
- `GET /api/v1/threats/stats` — Aggregated counts and average risk score.
- `GET /api/v1/threats/{threat_id}` — Threat detail + resolved supporting logs.
- `POST /api/v1/threats/detect` — Run rule-based + Isolation Forest + correlation pipeline (**Analyst / Admin**).
- `POST /api/v1/threats/ml/evaluate` — Evaluate Isolation Forest on labelled synthetic dataset (**Analyst / Admin**).
- `PATCH /api/v1/threats/{threat_id}/status` — Update threat workflow status + audit history (**Analyst / Admin**).

## Analytics
- `GET /api/v1/analytics/overview` — Pandas/NumPy aggregations and Plotly charts (`interval=hour|day`, `start_time`, `end_time`).

## Claude AI Security Assistant
- `POST /api/v1/assistant/chat` — Cybersecurity Q&A with optional `threat_id`, `log_ids`, `conversation_id`.
- `POST /api/v1/assistant/explain-threat/{threat_id}` — Explain threat alert (**Analyst / Admin**).
- `POST /api/v1/assistant/explain-logs` — Explain selected logs (**Analyst / Admin**).
- `GET /api/v1/assistant/conversations` — List user's conversations.
- `GET /api/v1/assistant/conversations/{conversation_id}` — Retrieve full conversation history.

## RAG Knowledge Base
- `POST /api/v1/rag/documents` — Upload `.pdf`, `.txt`, or `.md` reference (**Analyst / Admin**).
- `GET /api/v1/rag/documents` — List indexed reference documents.
- `DELETE /api/v1/rag/documents/{document_id}` — Remove document & chunks (**Admin**).
- `POST /api/v1/rag/query` — Semantic search (Voyage AI + Atlas Vector Search) and grounded answer with citations.

## AI Investigation Agent
- `POST /api/v1/agents/investigate` — Run controlled LangChain + Claude investigation (**Analyst / Admin**).
- `GET /api/v1/agents/investigations` — List historical investigations.
- `GET /api/v1/agents/investigations/{investigation_id}` — Fetch investigation report by UUID.

## Incidents & PDF Reports
- `POST /api/v1/incidents` — Create incident manually (**Analyst / Admin**).
- `POST /api/v1/incidents/from-threat/{threat_id}` — Create incident from threat (**Analyst / Admin**).
- `GET /api/v1/incidents` — Paginated/filtered incident list.
- `GET /api/v1/incidents/{incident_id}` — Incident details, notes, timeline, audit history.
- `PATCH /api/v1/incidents/{incident_id}` — Update status/severity/priority/owner/resolution (**Analyst / Admin**).
- `POST /api/v1/incidents/{incident_id}/notes` — Append analyst note (**Analyst / Admin**).
- `GET /api/v1/incidents/{incident_id}/report.pdf` — Download formatted PDF incident report.
