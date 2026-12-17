"""Tests for Module 4 (Claude Assistant), Module 5 (RAG), and Module 6 (Investigation Agent)."""

from datetime import datetime, timedelta, timezone
import io
import json
from typing import Any, Iterator
from unittest.mock import MagicMock, patch

import anthropic
from bson import ObjectId
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage
import pytest
from pymongo.errors import OperationFailure
from reportlab.pdfgen import canvas

from app.agents.investigation_agent import InvestigationAgentService
from app.api.agents import get_agent_db
from app.api.assistant import get_assistant_db
from app.api.rag import get_rag_db, get_rag_service
from app.core.config import Settings
from app.core.dependencies import (
    require_admin,
    require_analyst,
    require_authenticated_user,
)
from app.database.mongodb import mongodb_manager
from app.llm.claude_service import (
    CONVERSATIONS_COLLECTION_NAME,
    ClaudeAssistantService,
    ClaudeConfigurationError,
    ClaudeRateLimitError,
)
from app.main import app
from app.rag.embeddings import VoyageConfigurationError, VoyageEmbeddingProvider
from app.rag.service import RagKnowledgeService, chunk_text, extract_document_text
from app.rag.vector_store import (
    KNOWLEDGE_CHUNKS_COLLECTION,
    KNOWLEDGE_DOCUMENTS_COLLECTION,
    KnowledgeVectorStore,
    VectorSearchIndexError,
)
from app.schemas.agent import InvestigationTargetType
from app.schemas.user import UserResponse, UserRole


@pytest.fixture(autouse=True)
def clear_overrides() -> Iterator[None]:
    app.dependency_overrides.clear()
    yield
    app.dependency_overrides.clear()


def _sample_pdf_bytes(text: str) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.drawString(72, 720, text)
    c.save()
    return buf.getvalue()


def _user(role: UserRole = UserRole.ANALYST) -> UserResponse:
    return UserResponse(
        id=str(ObjectId()),
        name="Test User",
        email=f"{role.value}@example.com",
        role=role,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )


def test_claude_assistant_missing_key_rate_limit_and_conversation_history(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ClaudeAssistantService handles missing keys, rate limits, and preserves history."""
    monkeypatch.setattr(
        "app.llm.claude_service.get_settings",
        lambda: Settings(_env_file=None, anthropic_api_key=None),
    )
    mock_db = MagicMock()
    service_no_key = ClaudeAssistantService(database=mock_db)
    with pytest.raises(ClaudeConfigurationError, match="ANTHROPIC_API_KEY"):
        service_no_key.chat(user_id="u1", message="Explain brute force attacks.")

    monkeypatch.setattr(
        "app.llm.claude_service.get_settings",
        lambda: Settings(_env_file=None, anthropic_api_key="sk-ant-test-only"),
    )
    fake_client = MagicMock()
    fake_resp = MagicMock()
    fake_resp.model = "claude-sonnet-4-20250514"
    fake_resp.content = [
        MagicMock(
            text="Observed Evidence: 5 failed logins.\nAI Hypotheses: Possible brute force.\nRecommendations: Enable MFA."
        )
    ]
    fake_client.messages.create.return_value = fake_resp

    conv_docs: list[dict[str, Any]] = []

    class FakeConvCollection:
        def find_one(self, query: dict[str, Any]) -> dict[str, Any] | None:
            for d in conv_docs:
                if (
                    d["conversation_id"] == query["conversation_id"]
                    and d["user_id"] == query["user_id"]
                ):
                    return d
            return None

        def insert_one(self, doc: dict[str, Any]) -> MagicMock:
            doc["_id"] = ObjectId()
            conv_docs.append(doc)
            return MagicMock(inserted_id=doc["_id"])

        def update_one(self, query: dict[str, Any], update: dict[str, Any]) -> None:
            for d in conv_docs:
                if d["_id"] == query["_id"]:
                    for item in update.get("$push", {}).get("messages", {}).get("$each", []):
                        d["messages"].append(item)
                    for k, v in update.get("$set", {}).items():
                        d[k] = v

        def find(self, query: dict[str, Any]) -> Any:
            matched = [d for d in conv_docs if d["user_id"] == query["user_id"]]

            class _C:
                def sort(self, *_a: Any) -> "_C":
                    return self

                def limit(self, _n: int) -> list[dict[str, Any]]:
                    return matched

            return _C()

    mock_db.__getitem__.side_effect = (
        lambda name: FakeConvCollection() if name == CONVERSATIONS_COLLECTION_NAME else MagicMock()
    )

    service = ClaudeAssistantService(database=mock_db, client=fake_client)
    turn1 = service.chat(user_id="u1", message="What is credential stuffing?")
    assert "Observed Evidence" in turn1.answer

    turn2 = service.chat(
        user_id="u1",
        message="How do we mitigate it?",
        conversation_id=turn1.conversation_id,
    )
    assert turn2.conversation_id == turn1.conversation_id
    history = service.get_conversation("u1", turn1.conversation_id)
    assert history is not None
    assert len(history.messages) == 4
    assert len(service.list_conversations("u1")) == 1

    # RateLimitError mapping
    fake_client.messages.create.side_effect = anthropic.RateLimitError(
        message="rate limit",
        response=MagicMock(status_code=429, headers={}),
        body=None,
    )
    with pytest.raises(ClaudeRateLimitError, match="rate limit"):
        service.chat(user_id="u1", message="Another question")


def test_assistant_api_endpoints_and_error_status_codes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Assistant endpoints map missing API keys to 503 and preserve safe responses."""
    monkeypatch.setattr(
        "app.llm.claude_service.get_settings",
        lambda: Settings(_env_file=None, anthropic_api_key=None),
    )
    mock_db = MagicMock()
    analyst = _user(UserRole.ANALYST)
    app.dependency_overrides[get_assistant_db] = lambda: mock_db
    app.dependency_overrides[require_authenticated_user] = lambda: analyst
    app.dependency_overrides[require_analyst] = lambda: analyst

    with (
        patch.object(mongodb_manager, "connect", return_value=mock_db),
        patch("app.main.ensure_user_indexes"),
        patch("app.main.ensure_platform_indexes"),
        patch.object(mongodb_manager, "close"),
    ):
        client = TestClient(app)

    res = client.post("/api/v1/assistant/chat", json={"message": "Explain SQLi."})
    assert res.status_code == 503
    assert "ANTHROPIC_API_KEY" in res.json()["detail"]


def test_rag_pdf_txt_extraction_chunking_voyage_missing_key_and_vector_search(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RAG module extracts PDF/TXT, chunks cleanly, guards missing VOYAGE_API_KEY, and cites sources."""
    pdf_bytes = _sample_pdf_bytes(
        "OWASP Incident Response Guide: Always isolate affected hosts only after human authorization."
    )
    pdf_text, pdf_ext = extract_document_text(pdf_bytes, "owasp_ir.pdf")
    assert pdf_ext == "pdf"
    assert "OWASP Incident Response Guide" in pdf_text

    txt_text, txt_ext = extract_document_text(b"Line one. " * 120, "playbook.txt")
    assert txt_ext == "txt"
    chunks = chunk_text(txt_text, chunk_size=250, chunk_overlap=50)
    assert len(chunks) >= 3

    # Missing VOYAGE_API_KEY fails safely
    monkeypatch.setattr(
        "app.rag.embeddings.get_settings",
        lambda: Settings(_env_file=None, voyage_api_key=None),
    )
    with pytest.raises(VoyageConfigurationError, match="VOYAGE_API_KEY"):
        VoyageEmbeddingProvider().embed_query("how to handle brute force?")

    # Missing Atlas Vector Search index fails with clear setup instructions
    mock_db = MagicMock()
    mock_chunks = MagicMock()
    mock_chunks.aggregate.side_effect = OperationFailure("index not found")
    mock_db.__getitem__.side_effect = (
        lambda name: mock_chunks if name == KNOWLEDGE_CHUNKS_COLLECTION else MagicMock()
    )
    with pytest.raises(VectorSearchIndexError, match="atlas_vector_search.md"):
        KnowledgeVectorStore(database=mock_db).semantic_search(
            query_vector=[0.1, 0.2], top_k=3
        )

    # Unsupported query with no passages above min_score refuses unsupported answers
    mock_store = MagicMock()
    mock_store.semantic_search.return_value = []
    mock_embed = MagicMock()
    mock_embed.embed_query.return_value = [0.1, 0.2, 0.3]
    rag_service = RagKnowledgeService(
        vector_store=mock_store,
        embedding_provider=mock_embed,
        claude_service=MagicMock(),
    )
    ungrounded = rag_service.query(question="Unknown proprietary protocol?")
    assert ungrounded.grounded is False
    assert ungrounded.answer is None
    assert "cannot provide a grounded answer" in (ungrounded.note or "")

    # Grounded query cites retrieved passages
    from app.schemas.rag import RetrievedPassage

    mock_store.semantic_search.return_value = [
        RetrievedPassage(
            document_id="doc1",
            title="OWASP Cheat Sheet",
            filename="owasp.md",
            category="owasp",
            chunk_index=0,
            score=0.89,
            content="Enforce MFA and account lockout thresholds for brute force defense.",
        )
    ]
    mock_claude = MagicMock()
    mock_claude._call_claude.return_value = (
        "Enforce MFA and lockout thresholds [OWASP Cheat Sheet, Chunk 0].",
        "claude-sonnet-4-20250514",
    )
    rag_service_ok = RagKnowledgeService(
        vector_store=mock_store,
        embedding_provider=mock_embed,
        claude_service=mock_claude,
    )
    grounded = rag_service_ok.query(question="How to defend against brute force?")
    assert grounded.grounded is True
    assert "OWASP Cheat Sheet" in (grounded.answer or "")
    assert len(grounded.sources) == 1


def test_rag_api_upload_query_and_delete_endpoints() -> None:
    """RAG endpoints support document upload, listing, query, and admin delete."""
    mock_db = MagicMock()
    mock_docs = MagicMock()
    mock_chunks = MagicMock()
    doc_oid = ObjectId()
    now = datetime.now(timezone.utc)
    mock_docs.insert_one.return_value = MagicMock(inserted_id=doc_oid)
    mock_docs.find.return_value.sort.return_value.limit.return_value = [
        {
            "_id": doc_oid,
            "title": "NIST IR",
            "filename": "nist.txt",
            "file_type": "txt",
            "category": "incident_response",
            "chunk_count": 1,
            "embedding_model": "voyage-3.5",
            "uploaded_by": "analyst@example.com",
            "created_at": now,
        }
    ]
    mock_docs.delete_one.return_value = MagicMock(deleted_count=1)
    mock_db.__getitem__.side_effect = (
        lambda name: mock_docs if name == KNOWLEDGE_DOCUMENTS_COLLECTION else mock_chunks
    )

    mock_embed = MagicMock()
    mock_embed.embed_texts.return_value = [[0.1, 0.2, 0.3]]
    mock_embed.embed_query.return_value = [0.1, 0.2, 0.3]

    service = RagKnowledgeService(
        vector_store=KnowledgeVectorStore(database=mock_db),
        embedding_provider=mock_embed,
        claude_service=MagicMock(),
    )

    analyst = _user(UserRole.ANALYST)
    admin = _user(UserRole.ADMIN)
    app.dependency_overrides[get_rag_db] = lambda: mock_db
    app.dependency_overrides[get_rag_service] = lambda: service
    app.dependency_overrides[require_authenticated_user] = lambda: analyst
    app.dependency_overrides[require_analyst] = lambda: analyst
    app.dependency_overrides[require_admin] = lambda: admin

    with (
        patch.object(mongodb_manager, "connect", return_value=mock_db),
        patch("app.main.ensure_user_indexes"),
        patch("app.main.ensure_platform_indexes"),
        patch.object(mongodb_manager, "close"),
    ):
        client = TestClient(app)

    up_res = client.post(
        "/api/v1/rag/documents",
        files={"file": ("nist.txt", b"NIST SP 800-61 incident containment guidance.", "text/plain")},
        data={"title": "NIST IR", "category": "incident_response"},
    )
    assert up_res.status_code == 201
    assert up_res.json()["chunk_count"] == 1

    list_res = client.get("/api/v1/rag/documents")
    assert list_res.status_code == 200
    assert len(list_res.json()) == 1

    del_res = client.delete(f"/api/v1/rag/documents/{doc_oid}")
    assert del_res.status_code == 200
    assert del_res.json()["status"] == "deleted"

    invalid_del_res = client.delete("/api/v1/rag/documents/not-a-valid-objectid")
    assert invalid_del_res.status_code == 400
    assert invalid_del_res.json()["detail"] == "Invalid document ID format."


def test_investigation_agent_executes_controlled_tools_and_enforces_human_approval() -> None:
    """InvestigationAgentService runs read-only tools, preserves evidence, and enforces human approval."""
    mock_db = MagicMock()
    threat_oid = ObjectId()
    log_oid = ObjectId()
    now = datetime(2026, 12, 17, 11, 0, tzinfo=timezone.utc)

    threat_doc = {
        "_id": threat_oid,
        "fingerprint": "fp-agent",
        "title": "Brute Force on SSH",
        "threat_type": "brute_force_login",
        "detection_method": "rule_based",
        "severity": "high",
        "status": "open",
        "risk_score": 82,
        "confidence": 0.9,
        "source_ip": "203.0.113.55",
        "username": "admin",
        "description": "6 failed logins from 203.0.113.55.",
        "reasons": ["6 failed logins"],
        "related_log_ids": [str(log_oid)],
        "occurrence_count": 1,
        "window_start": now,
        "window_end": now + timedelta(minutes=15),
        "detected_at": now,
        "last_seen": now,
        "explainability": [],
        "history": [],
        "metadata": {},
    }
    log_doc = {
        "_id": log_oid,
        "timestamp": now,
        "ingested_at": now,
        "source": "ssh",
        "event_type": "auth_failure",
        "severity": "high",
        "source_ip": "203.0.113.55",
        "username": "admin",
        "action": "login",
        "status": "failed",
        "message": "Invalid password",
        "raw_event": {"raw": "line"},
    }
    inv_docs: list[dict[str, Any]] = []

    threat_coll = MagicMock()
    threat_coll.find_one.return_value = threat_doc
    threat_coll.count_documents.return_value = 1
    threat_coll.find.return_value.sort.return_value.skip.return_value.limit.return_value = [threat_doc]

    log_cursor = MagicMock()
    log_cursor.skip.return_value.limit.return_value = [log_doc]
    log_cursor.__iter__.return_value = iter([log_doc])
    log_coll = MagicMock()
    log_coll.find.return_value.sort.return_value = log_cursor
    log_coll.count_documents.return_value = 1

    inv_coll = MagicMock()
    inv_coll.insert_one.side_effect = lambda d: inv_docs.append(d)
    inv_coll.find.return_value.sort.return_value.limit.side_effect = lambda _n: inv_docs
    inv_coll.find_one.side_effect = lambda q: next(
        (d for d in inv_docs if d["investigation_id"] == q["investigation_id"]), None
    )

    def _get_coll(name: str) -> Any:
        if name == "threat_events":
            return threat_coll
        if name == "security_logs":
            return log_coll
        if name == "investigations":
            return inv_coll
        return MagicMock()

    mock_db.__getitem__.side_effect = _get_coll

    # Fake LangChain model invoking two read-only tools then synthesizing JSON report
    first_ai = AIMessage(
        content="",
        tool_calls=[
            {
                "id": "call_1",
                "name": "lookup_threat_or_incident",
                "args": {"target_type": "threat", "target_id": str(threat_oid)},
            },
            {
                "id": "call_2",
                "name": "correlate_suspicious_activity",
                "args": {"source_ip": "203.0.113.55"},
            },
        ],
    )
    final_ai = AIMessage(
        content=json.dumps(
            {
                "summary": "Confirmed repeated SSH brute force attempts from 203.0.113.55.",
                "observed_evidence": ["6 failed SSH auth attempts targeting admin."],
                "ai_hypotheses": ["Automated credential guessing activity."],
                "correlated_activity": ["Single IP 203.0.113.55 linked to threat and logs."],
                "knowledge_references": ["NIST SP 800-61 Containment Guidelines"],
                "recommended_actions": [
                    {
                        "action": "Review firewall ACL for 203.0.113.55 and enforce SSH key auth",
                        "priority": "high",
                        "rationale": "Stop repeated authentication probes after analyst sign-off.",
                    }
                ],
            }
        ),
        response_metadata={"model_name": "claude-sonnet-4-20250514"},
    )
    fake_bound_llm = MagicMock()
    fake_bound_llm.invoke.side_effect = [first_ai, final_ai]
    fake_llm = MagicMock()
    fake_llm.bind_tools.return_value = fake_bound_llm

    mock_rag = MagicMock()
    mock_rag.retrieve.return_value = []

    agent_service = InvestigationAgentService(
        database=mock_db, chat_model=fake_llm, rag_service=mock_rag
    )
    report = agent_service.investigate(
        target_type=InvestigationTargetType.THREAT,
        target_id=str(threat_oid),
        initiated_by="analyst@example.com",
    )

    assert report.human_approval_required is True
    assert report.recommended_actions[0].requires_human_approval is True
    assert str(threat_oid) in report.supporting_threat_ids
    assert str(log_oid) in report.supporting_log_ids
    assert len(report.tool_trace) == 2
    assert len(agent_service.list_investigations()) == 1
    assert agent_service.get_investigation(report.investigation_id) is not None

    # Verify API route wiring & RBAC
    analyst = _user(UserRole.ANALYST)
    app.dependency_overrides[get_agent_db] = lambda: mock_db
    app.dependency_overrides[require_analyst] = lambda: analyst
    app.dependency_overrides[require_authenticated_user] = lambda: analyst

    with (
        patch.object(mongodb_manager, "connect", return_value=mock_db),
        patch("app.main.ensure_user_indexes"),
        patch("app.main.ensure_platform_indexes"),
        patch.object(mongodb_manager, "close"),
    ):
        client = TestClient(app)

    list_res = client.get("/api/v1/agents/investigations")
    assert list_res.status_code == 200
    assert len(list_res.json()) == 1
