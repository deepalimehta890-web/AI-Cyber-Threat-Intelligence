"""Pydantic v2 schemas for the Claude AI Security Assistant."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AssistantMessage(BaseModel):
    """Single message turn stored in an AI Security Assistant conversation."""

    model_config = ConfigDict(extra="forbid")

    role: str
    content: str
    timestamp: datetime


class AssistantChatRequest(BaseModel):
    """Request payload for cybersecurity Q&A and alert/log contextual chat."""

    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=1, max_length=4000)
    conversation_id: str | None = Field(default=None, max_length=120)
    threat_id: str | None = Field(default=None, max_length=120)
    log_ids: list[str] = Field(default_factory=list, max_length=25)


class AssistantExplainLogsRequest(BaseModel):
    """Request payload to explain a selected set of stored security logs."""

    model_config = ConfigDict(extra="forbid")

    log_ids: list[str] = Field(..., min_length=1, max_length=25)
    question: str | None = Field(default=None, max_length=1000)
    conversation_id: str | None = Field(default=None, max_length=120)


class AssistantChatResponse(BaseModel):
    """Structured response from Claude AI Security Assistant."""

    model_config = ConfigDict(extra="forbid")

    conversation_id: str
    answer: str
    model: str
    referenced_threat_ids: list[str] = Field(default_factory=list)
    referenced_log_ids: list[str] = Field(default_factory=list)
    evidence_disclaimer: str = (
        "AI responses separate observed evidence from analytical hypotheses; "
        "no autonomous security actions are taken."
    )


class ConversationSummary(BaseModel):
    """Summary metadata for a stored assistant conversation."""

    model_config = ConfigDict(extra="forbid")

    conversation_id: str
    title: str
    message_count: int
    updated_at: datetime


class ConversationDetailResponse(BaseModel):
    """Full conversation history with referenced threat/log identifiers."""

    model_config = ConfigDict(extra="forbid")

    conversation_id: str
    title: str
    messages: list[AssistantMessage] = Field(default_factory=list)
    referenced_threat_ids: list[str] = Field(default_factory=list)
    referenced_log_ids: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)
