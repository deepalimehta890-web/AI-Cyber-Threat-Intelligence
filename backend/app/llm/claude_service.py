"""Official Anthropic Claude SDK integration and conversation persistence."""

from datetime import datetime, timezone
import json
import logging
from typing import Any
import uuid

import anthropic
from pymongo import DESCENDING
from pymongo.collection import Collection
from pymongo.database import Database
from pymongo.errors import PyMongoError

from app.core.config import get_settings
from app.database.log_repository import SecurityLogRepository
from app.database.mongodb import MongoDBConnectionError, get_database
from app.database.threat_repository import ThreatRepository
from app.schemas.assistant import (
    AssistantChatResponse,
    AssistantMessage,
    ConversationDetailResponse,
    ConversationSummary,
)
from app.schemas.log import SecurityLogResponse
from app.schemas.threat import ThreatEventResponse

logger: logging.Logger = logging.getLogger(__name__)

CONVERSATIONS_COLLECTION_NAME: str = "ai_conversations"

_ASSISTANT_SYSTEM_PROMPT: str = (
    "You are a defensive Cybersecurity & Data Intelligence Assistant. "
    "Analyze only the provided evidence and established defensive cybersecurity principles. "
    "Clearly separate:\n"
    "1. Observed Evidence (facts directly present in the provided threats/logs)\n"
    "2. AI-Generated Hypotheses (plausible interpretations or possibilities)\n"
    "3. Defensive Recommendations (actionable containment, investigation, and hardening steps requiring human approval)\n"
    "Never fabricate log entries, IP addresses, timestamps, CVEs, or findings not supported by evidence. "
    "If evidence is insufficient, state clearly what is missing."
)


class ClaudeServiceError(RuntimeError):
    """Base error for Claude AI Assistant operations."""


class ClaudeConfigurationError(ClaudeServiceError):
    """Raised when ANTHROPIC_API_KEY is missing or invalid."""


class ClaudeRateLimitError(ClaudeServiceError):
    """Raised when the Anthropic API rate limit is exceeded."""


class ClaudeUpstreamError(ClaudeServiceError):
    """Raised when the Anthropic API call fails."""


class ClaudeDatabaseError(ClaudeServiceError):
    """Raised when assistant conversation persistence fails."""


def _sanitize_log_for_llm(log: SecurityLogResponse) -> dict[str, Any]:
    """Strip raw_event and noisy internals before sending log context to Claude."""
    return {
        "id": log.id,
        "timestamp": log.timestamp.isoformat(),
        "source": log.source,
        "event_type": log.event_type,
        "severity": log.severity.value,
        "source_ip": log.source_ip,
        "destination_ip": log.destination_ip,
        "username": log.username,
        "action": log.action,
        "status": log.status,
        "message": log.message[:500],
    }


def _sanitize_threat_for_llm(threat: ThreatEventResponse) -> dict[str, Any]:
    """Build a concise, credential-free threat context object for Claude."""
    return {
        "id": threat.id,
        "title": threat.title,
        "threat_type": threat.threat_type,
        "detection_method": threat.detection_method.value,
        "severity": threat.severity.value,
        "status": threat.status.value,
        "risk_score": threat.risk_score,
        "confidence": threat.confidence,
        "source_ip": threat.source_ip,
        "username": threat.username,
        "description": threat.description,
        "reasons": threat.reasons,
        "related_log_ids": threat.related_log_ids[:20],
        "window_start": threat.window_start.isoformat(),
        "window_end": threat.window_end.isoformat(),
    }


class ClaudeAssistantService:
    """Service managing defensive Claude AI analysis and conversation history."""

    def __init__(
        self,
        *,
        database: Database[dict[str, Any]] | None = None,
        client: Any | None = None,
        log_repository: SecurityLogRepository | None = None,
        threat_repository: ThreatRepository | None = None,
    ) -> None:
        self._database: Database[dict[str, Any]] | None = database
        self._client: Any | None = client
        self._log_repository: SecurityLogRepository | None = log_repository
        self._threat_repository: ThreatRepository | None = threat_repository

    @property
    def _collection(self) -> Collection[dict[str, Any]]:
        try:
            target_db = self._database if self._database is not None else get_database()
        except MongoDBConnectionError:
            raise ClaudeDatabaseError("MongoDB database is unavailable.") from None
        return target_db[CONVERSATIONS_COLLECTION_NAME]

    def _get_log_repo(self) -> SecurityLogRepository:
        if self._log_repository is not None:
            return self._log_repository
        return SecurityLogRepository(database=self._database)

    def _get_threat_repo(self) -> ThreatRepository:
        if self._threat_repository is not None:
            return self._threat_repository
        return ThreatRepository(database=self._database)

    def _get_anthropic_client(self) -> anthropic.Anthropic:
        if self._client is not None:
            return self._client
        current_settings = get_settings()
        try:
            api_key = current_settings.get_anthropic_api_key()
        except ValueError as exc:
            raise ClaudeConfigurationError(str(exc)) from None
        return anthropic.Anthropic(api_key=api_key)

    def _call_claude(
        self,
        messages: list[dict[str, str]],
        *,
        system_prompt: str = _ASSISTANT_SYSTEM_PROMPT,
    ) -> tuple[str, str]:
        """Invoke Anthropic Messages API with safe error handling."""
        current_settings = get_settings()
        client = self._get_anthropic_client()
        model_name = current_settings.claude_model

        try:
            response = client.messages.create(
                model=model_name,
                max_tokens=current_settings.claude_max_tokens,
                system=system_prompt,
                messages=messages,
            )
        except anthropic.RateLimitError:
            logger.warning("Anthropic API rate limit encountered.")
            raise ClaudeRateLimitError(
                "Claude AI rate limit reached. Please retry shortly."
            ) from None
        except anthropic.AuthenticationError:
            logger.error("Anthropic API authentication failed.")
            raise ClaudeConfigurationError(
                "Claude AI authentication failed. Verify ANTHROPIC_API_KEY configuration."
            ) from None
        except (anthropic.APIConnectionError, anthropic.APIStatusError) as exc:
            logger.error("Anthropic API error (%s).", type(exc).__name__)
            raise ClaudeUpstreamError(
                "Claude AI service is temporarily unavailable."
            ) from None

        text_parts: list[str] = []
        for block in getattr(response, "content", []):
            text_val = getattr(block, "text", None)
            if isinstance(text_val, str):
                text_parts.append(text_val)
        answer = "\n".join(text_parts).strip()
        if not answer:
            raise ClaudeUpstreamError("Claude AI returned an empty response.")
        return answer, getattr(response, "model", model_name)

    def chat(
        self,
        *,
        user_id: str,
        message: str,
        conversation_id: str | None = None,
        threat_id: str | None = None,
        log_ids: list[str] | None = None,
    ) -> AssistantChatResponse:
        """Process a defensive cybersecurity Q&A or contextual analysis turn."""
        conv_id = (conversation_id or "").strip() or str(uuid.uuid4())
        now = datetime.now(timezone.utc)

        existing_doc: dict[str, Any] | None = None
        if conversation_id:
            try:
                existing_doc = self._collection.find_one(
                    {"conversation_id": conv_id, "user_id": user_id}
                )
            except PyMongoError:
                raise ClaudeDatabaseError("Failed to load conversation history.") from None

        history_messages: list[dict[str, str]] = []
        if existing_doc is not None:
            for item in existing_doc.get("messages", [])[-10:]:
                if item.get("role") in ("user", "assistant") and item.get("content"):
                    history_messages.append(
                        {"role": item["role"], "content": item["content"]}
                    )

        referenced_threat_ids: list[str] = list(
            existing_doc.get("referenced_threat_ids", []) if existing_doc else []
        )
        referenced_log_ids: list[str] = list(
            existing_doc.get("referenced_log_ids", []) if existing_doc else []
        )

        context_bundle: dict[str, Any] = {}
        effective_log_ids: list[str] = list(log_ids or [])

        if threat_id:
            threat = self._get_threat_repo().get_by_id(threat_id)
            if threat is not None:
                context_bundle["threat"] = _sanitize_threat_for_llm(threat)
                if threat.id not in referenced_threat_ids:
                    referenced_threat_ids.append(threat.id)
                for lid in threat.related_log_ids[:15]:
                    if lid not in effective_log_ids:
                        effective_log_ids.append(lid)

        if effective_log_ids:
            logs = self._get_log_repo().get_logs_by_ids(effective_log_ids[:20])
            if logs:
                context_bundle["logs"] = [_sanitize_log_for_llm(log) for log in logs]
                for log in logs:
                    if log.id not in referenced_log_ids:
                        referenced_log_ids.append(log.id)

        user_prompt = message.strip()
        if context_bundle:
            user_prompt = (
                f"{user_prompt}\n\n"
                f"Sanitized Evidence Context (JSON):\n"
                f"{json.dumps(context_bundle, indent=2)}"
            )

        llm_messages = [*history_messages, {"role": "user", "content": user_prompt}]
        answer, model_used = self._call_claude(llm_messages)

        new_turns = [
            AssistantMessage(role="user", content=message.strip(), timestamp=now).model_dump(),
            AssistantMessage(
                role="assistant", content=answer, timestamp=datetime.now(timezone.utc)
            ).model_dump(),
        ]

        try:
            if existing_doc is None:
                title = message.strip()[:80]
                self._collection.insert_one(
                    {
                        "conversation_id": conv_id,
                        "user_id": user_id,
                        "title": title,
                        "messages": new_turns,
                        "referenced_threat_ids": referenced_threat_ids,
                        "referenced_log_ids": referenced_log_ids,
                        "created_at": now,
                        "updated_at": now,
                    }
                )
            else:
                self._collection.update_one(
                    {"_id": existing_doc["_id"]},
                    {
                        "$push": {"messages": {"$each": new_turns}},
                        "$set": {
                            "referenced_threat_ids": referenced_threat_ids,
                            "referenced_log_ids": referenced_log_ids,
                            "updated_at": datetime.now(timezone.utc),
                        },
                    },
                )
        except PyMongoError:
            raise ClaudeDatabaseError("Failed to save conversation history.") from None

        return AssistantChatResponse(
            conversation_id=conv_id,
            answer=answer,
            model=model_used,
            referenced_threat_ids=referenced_threat_ids,
            referenced_log_ids=referenced_log_ids,
        )

    def explain_threat(
        self,
        *,
        user_id: str,
        threat_id: str,
        conversation_id: str | None = None,
    ) -> AssistantChatResponse:
        """Explain a specific threat event and its supporting logs via Claude."""
        threat = self._get_threat_repo().get_by_id(threat_id)
        if threat is None:
            raise ValueError("Threat event not found.")
        return self.chat(
            user_id=user_id,
            message=(
                f"Explain threat '{threat.title}' ({threat.threat_type}, severity={threat.severity.value}, "
                f"risk_score={threat.risk_score}), summarize observed log evidence, distinguish hypotheses, "
                "and list defensive recommendations."
            ),
            conversation_id=conversation_id,
            threat_id=threat.id,
        )

    def explain_logs(
        self,
        *,
        user_id: str,
        log_ids: list[str],
        question: str | None = None,
        conversation_id: str | None = None,
    ) -> AssistantChatResponse:
        """Explain suspicious patterns across selected stored security logs."""
        prompt = (
            question.strip()
            if question and question.strip()
            else "Analyze these security logs, explain any suspicious patterns, distinguish observed evidence from hypotheses, and suggest defensive steps."
        )
        return self.chat(
            user_id=user_id,
            message=prompt,
            conversation_id=conversation_id,
            log_ids=log_ids,
        )

    def list_conversations(self, user_id: str, *, limit: int = 30) -> list[ConversationSummary]:
        """List recent assistant conversations owned by the user."""
        try:
            cursor = (
                self._collection.find({"user_id": user_id})
                .sort("updated_at", DESCENDING)
                .limit(limit)
            )
            summaries: list[ConversationSummary] = []
            for doc in cursor:
                updated = doc.get("updated_at") or doc.get("created_at") or datetime.now(timezone.utc)
                if updated.tzinfo is None:
                    updated = updated.replace(tzinfo=timezone.utc)
                summaries.append(
                    ConversationSummary(
                        conversation_id=doc["conversation_id"],
                        title=doc.get("title", "Security Conversation"),
                        message_count=len(doc.get("messages", [])),
                        updated_at=updated,
                    )
                )
            return summaries
        except PyMongoError:
            raise ClaudeDatabaseError("Failed to list conversations.") from None

    def get_conversation(
        self, user_id: str, conversation_id: str
    ) -> ConversationDetailResponse | None:
        """Retrieve full message history for a specific conversation owned by the user."""
        try:
            doc = self._collection.find_one(
                {"conversation_id": conversation_id.strip(), "user_id": user_id}
            )
        except PyMongoError:
            raise ClaudeDatabaseError("Failed to retrieve conversation.") from None

        if doc is None:
            return None

        created = doc["created_at"]
        updated = doc["updated_at"]
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        if updated.tzinfo is None:
            updated = updated.replace(tzinfo=timezone.utc)

        messages = [
            AssistantMessage(
                role=m["role"],
                content=m["content"],
                timestamp=(
                    m["timestamp"].replace(tzinfo=timezone.utc)
                    if m["timestamp"].tzinfo is None
                    else m["timestamp"]
                ),
            )
            for m in doc.get("messages", [])
        ]

        return ConversationDetailResponse(
            conversation_id=doc["conversation_id"],
            title=doc.get("title", "Security Conversation"),
            messages=messages,
            referenced_threat_ids=doc.get("referenced_threat_ids", []),
            referenced_log_ids=doc.get("referenced_log_ids", []),
            created_at=created,
            updated_at=updated,
        )
