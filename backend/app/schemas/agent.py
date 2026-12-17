"""Pydantic v2 schemas for the LangChain + Claude AI Investigation Agent."""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class InvestigationTargetType(StrEnum):
    """Supported entity types for AI investigation workflows."""

    THREAT = "threat"
    INCIDENT = "incident"


class ToolExecutionTrace(BaseModel):
    """Audit record of a controlled read-only tool call during investigation."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    status: str
    summary: str


class ProposedDefensiveAction(BaseModel):
    """Recommended defensive next step requiring mandatory human approval."""

    model_config = ConfigDict(extra="forbid")

    action: str
    priority: str = "medium"
    rationale: str
    requires_human_approval: bool = True


class InvestigationRequest(BaseModel):
    """Input payload to start a controlled AI investigation."""

    model_config = ConfigDict(extra="forbid")

    target_type: InvestigationTargetType = InvestigationTargetType.THREAT
    target_id: str = Field(..., min_length=1, max_length=120)
    analyst_instructions: str | None = Field(default=None, max_length=1000)


class InvestigationReportResponse(BaseModel):
    """Structured investigation report with evidence references and tool trace."""

    model_config = ConfigDict(from_attributes=True, extra="ignore")

    investigation_id: str
    target_type: InvestigationTargetType
    target_id: str
    initiated_by: str
    summary: str
    observed_evidence: list[str] = Field(default_factory=list)
    ai_hypotheses: list[str] = Field(default_factory=list)
    correlated_activity: list[str] = Field(default_factory=list)
    knowledge_references: list[str] = Field(default_factory=list)
    recommended_actions: list[ProposedDefensiveAction] = Field(default_factory=list)
    supporting_threat_ids: list[str] = Field(default_factory=list)
    supporting_log_ids: list[str] = Field(default_factory=list)
    tool_trace: list[ToolExecutionTrace] = Field(default_factory=list)
    model: str
    human_approval_required: bool = True
    created_at: datetime
