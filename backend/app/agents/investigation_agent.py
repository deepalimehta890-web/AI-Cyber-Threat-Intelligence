"""LangChain + Claude AI Investigation Agent with controlled read-only tools."""

from datetime import datetime, timezone
import json
import logging
from typing import Any
import uuid

from langchain_anthropic import ChatAnthropic
from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool
from pydantic import BaseModel, Field
from pymongo import DESCENDING
from pymongo.collection import Collection
from pymongo.database import Database
from pymongo.errors import PyMongoError

from app.core.config import get_settings
from app.database.log_repository import SecurityLogRepository
from app.database.mongodb import MongoDBConnectionError, get_database
from app.database.threat_repository import ThreatRepository
from app.incidents.repository import IncidentRepository
from app.llm.claude_service import (
    ClaudeConfigurationError,
    ClaudeRateLimitError,
    ClaudeUpstreamError,
    _sanitize_log_for_llm,
    _sanitize_threat_for_llm,
)
from app.rag.service import RagKnowledgeService
from app.schemas.agent import (
    InvestigationReportResponse,
    InvestigationTargetType,
    ProposedDefensiveAction,
    ToolExecutionTrace,
)

logger: logging.Logger = logging.getLogger(__name__)

INVESTIGATIONS_COLLECTION_NAME: str = "investigations"

_AGENT_SYSTEM_PROMPT: str = (
    "You are a Defensive Cybersecurity Investigation Agent. "
    "Use the provided read-only investigation tools to inspect the target threat/incident, "
    "retrieve supporting security logs, correlate related activity, and search the RAG knowledge base. "
    "You NEVER block IPs, delete records, or execute changes—every proposed action requires mandatory human approval.\n\n"
    "After gathering evidence, respond ONLY with a valid JSON object matching this exact schema:\n"
    "{\n"
    '  "summary": "Concise executive summary of what happened",\n'
    '  "observed_evidence": ["Factual evidence directly observed in tools"],\n'
    '  "ai_hypotheses": ["Plausible analytical interpretations clearly marked as hypotheses"],\n'
    '  "correlated_activity": ["Correlated IPs, accounts, or multi-event patterns"],\n'
    '  "knowledge_references": ["Document citations or defensive playbook guidance"],\n'
    '  "recommended_actions": [\n'
    '    {"action": "Defensive next step", "priority": "high|medium|low", "rationale": "Why"}\n'
    "  ]\n"
    "}"
)


class InvestigationAgentError(RuntimeError):
    """Base error for AI investigation agent failures."""


class InvestigationTargetNotFoundError(InvestigationAgentError):
    """Raised when the requested threat or incident ID does not exist."""


class InvestigationDatabaseError(InvestigationAgentError):
    """Raised when MongoDB reads/writes for investigations fail."""


class _TargetLookupInput(BaseModel):
    target_type: str = Field(..., description="'threat' or 'incident'")
    target_id: str = Field(..., description="MongoDB ObjectId of the threat or incident")


class _LogLookupInput(BaseModel):
    log_ids: list[str] = Field(default_factory=list, description="List of log ObjectIds")
    source_ip: str | None = Field(default=None, description="Optional source IP to query")


class _CorrelateInput(BaseModel):
    source_ip: str = Field(..., description="Source IP address to correlate across logs")


class _RagSearchInput(BaseModel):
    query: str = Field(..., description="Cybersecurity playbook or OWASP/IR query")


def _extract_json_block(text: str) -> dict[str, Any]:
    """Parse structured JSON from Claude's final response, handling fenced blocks."""
    cleaned = text.strip()
    if "```" in cleaned:
        parts = cleaned.split("```")
        for part in parts:
            candidate = part.strip()
            if candidate.startswith("json"):
                candidate = candidate[4:].strip()
            if candidate.startswith("{") and candidate.endswith("}"):
                cleaned = candidate
                break
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    return {
        "summary": text.strip() or "Investigation completed.",
        "observed_evidence": [],
        "ai_hypotheses": [],
        "correlated_activity": [],
        "knowledge_references": [],
        "recommended_actions": [],
    }


class InvestigationAgentService:
    """Controlled LangChain + Claude investigation workflow with evidence preservation."""

    def __init__(
        self,
        *,
        database: Database[dict[str, Any]] | None = None,
        chat_model: Any | None = None,
        rag_service: RagKnowledgeService | None = None,
    ) -> None:
        self._database: Database[dict[str, Any]] | None = database
        self._chat_model: Any | None = chat_model
        self._rag_service: RagKnowledgeService | None = rag_service

    def _get_db(self) -> Database[dict[str, Any]]:
        try:
            return self._database if self._database is not None else get_database()
        except MongoDBConnectionError:
            raise InvestigationDatabaseError("MongoDB database is unavailable.") from None

    @property
    def _collection(self) -> Collection[dict[str, Any]]:
        return self._get_db()[INVESTIGATIONS_COLLECTION_NAME]

    def _build_chat_model(self) -> Any:
        if self._chat_model is not None:
            return self._chat_model
        current_settings = get_settings()
        try:
            api_key = current_settings.get_anthropic_api_key()
        except ValueError as exc:
            raise ClaudeConfigurationError(str(exc)) from None
        return ChatAnthropic(
            model=current_settings.claude_model,
            api_key=api_key,
            max_tokens=current_settings.claude_max_tokens,
            temperature=0,
        )

    def investigate(
        self,
        *,
        target_type: InvestigationTargetType,
        target_id: str,
        initiated_by: str,
        analyst_instructions: str | None = None,
    ) -> InvestigationReportResponse:
        """Execute a multi-tool LangChain investigation and persist the structured report."""
        db = self._get_db()
        threat_repo = ThreatRepository(database=db)
        log_repo = SecurityLogRepository(database=db)
        incident_repo = IncidentRepository(database=db)
        rag_service = self._rag_service or RagKnowledgeService()

        supporting_threat_ids: set[str] = set()
        supporting_log_ids: set[str] = set()
        tool_trace: list[ToolExecutionTrace] = []

        # Pre-verify target existence cleanly so invalid IDs fail before invoking LLM.
        if target_type == InvestigationTargetType.THREAT:
            initial_threat = threat_repo.get_by_id(target_id)
            if initial_threat is None:
                raise InvestigationTargetNotFoundError("Target threat event not found.")
            supporting_threat_ids.add(initial_threat.id)
            supporting_log_ids.update(initial_threat.related_log_ids)
        else:
            initial_incident = incident_repo.get_by_id(target_id)
            if initial_incident is None:
                raise InvestigationTargetNotFoundError("Target incident not found.")
            supporting_threat_ids.update(initial_incident.related_threat_ids)
            supporting_log_ids.update(initial_incident.related_log_ids)

        @tool("lookup_threat_or_incident", args_schema=_TargetLookupInput)
        def lookup_threat_or_incident(target_type: str, target_id: str) -> str:
            """Retrieve sanitized threat event or incident metadata from MongoDB."""
            if target_type == "threat":
                item = threat_repo.get_by_id(target_id)
                if item is None:
                    return json.dumps({"found": False})
                supporting_threat_ids.add(item.id)
                supporting_log_ids.update(item.related_log_ids)
                return json.dumps({"found": True, "threat": _sanitize_threat_for_llm(item)})

            incident = incident_repo.get_by_id(target_id)
            if incident is None:
                return json.dumps({"found": False})
            supporting_threat_ids.update(incident.related_threat_ids)
            supporting_log_ids.update(incident.related_log_ids)
            linked_threats = [
                _sanitize_threat_for_llm(t)
                for tid in incident.related_threat_ids
                if (t := threat_repo.get_by_id(tid)) is not None
            ]
            return json.dumps(
                {
                    "found": True,
                    "incident": {
                        "id": incident.id,
                        "title": incident.title,
                        "description": incident.description,
                        "severity": incident.severity.value,
                        "priority": incident.priority.value,
                        "status": incident.status.value,
                        "related_threat_ids": incident.related_threat_ids,
                        "related_log_ids": incident.related_log_ids[:20],
                    },
                    "linked_threats": linked_threats,
                }
            )

        @tool("fetch_related_security_logs", args_schema=_LogLookupInput)
        def fetch_related_security_logs(
            log_ids: list[str] | None = None,
            source_ip: str | None = None,
        ) -> str:
            """Retrieve sanitized security log evidence by ID or source IP."""
            collected = []
            if log_ids:
                collected.extend(log_repo.get_logs_by_ids(log_ids[:20]))
            if source_ip:
                ip_logs, _ = log_repo.list_logs(page=1, page_size=15, source_ip=source_ip)
                seen = {item.id for item in collected}
                for item in ip_logs:
                    if item.id not in seen:
                        collected.append(item)
            for item in collected:
                supporting_log_ids.add(item.id)
            return json.dumps(
                {
                    "count": len(collected),
                    "logs": [_sanitize_log_for_llm(item) for item in collected[:20]],
                }
            )

        @tool("correlate_suspicious_activity", args_schema=_CorrelateInput)
        def correlate_suspicious_activity(source_ip: str) -> str:
            """Correlate recent logs and threats associated with a source IP address."""
            ip_logs, total_logs = log_repo.list_logs(page=1, page_size=30, source_ip=source_ip)
            ip_threats, total_threats = threat_repo.list_threats(
                page=1, page_size=20, search=source_ip
            )
            matching_threats = [t for t in ip_threats if t.source_ip == source_ip]
            for item in ip_logs:
                supporting_log_ids.add(item.id)
            for t in matching_threats:
                supporting_threat_ids.add(t.id)
            event_types = sorted({item.event_type for item in ip_logs})
            usernames = sorted({item.username for item in ip_logs if item.username})
            return json.dumps(
                {
                    "source_ip": source_ip,
                    "total_logs_for_ip": total_logs,
                    "total_threats_for_ip": len(matching_threats) or total_threats,
                    "observed_event_types": event_types,
                    "observed_usernames": usernames[:10],
                    "threats": [_sanitize_threat_for_llm(t) for t in matching_threats],
                }
            )

        @tool("search_knowledge_base", args_schema=_RagSearchInput)
        def search_knowledge_base(query: str) -> str:
            """Search approved cybersecurity RAG knowledge base documents for guidance."""
            try:
                passages = rag_service.retrieve(question=query, top_k=3, min_score=0.3)
                return json.dumps(
                    {
                        "available": True,
                        "count": len(passages),
                        "passages": [
                            {
                                "title": p.title,
                                "chunk_index": p.chunk_index,
                                "score": p.score,
                                "content": p.content[:600],
                            }
                            for p in passages
                        ],
                    }
                )
            except Exception as exc:
                return json.dumps(
                    {
                        "available": False,
                        "reason": str(exc),
                        "passages": [],
                    }
                )

        tools = [
            lookup_threat_or_incident,
            fetch_related_security_logs,
            correlate_suspicious_activity,
            search_knowledge_base,
        ]
        tool_map = {t.name: t for t in tools}

        llm = self._build_chat_model()
        llm_with_tools = llm.bind_tools(tools)

        prompt_parts = [
            f"Investigate {target_type.value} with ID '{target_id}'.",
            "Use your tools to inspect the target, fetch related logs, correlate IP/user activity, "
            "and consult the RAG knowledge base when applicable.",
        ]
        if analyst_instructions and analyst_instructions.strip():
            prompt_parts.append(f"Analyst focus: {analyst_instructions.strip()}")

        messages: list[Any] = [
            SystemMessage(content=_AGENT_SYSTEM_PROMPT),
            HumanMessage(content="\n".join(prompt_parts)),
        ]

        final_ai_text: str = ""
        model_name: str = get_settings().claude_model

        try:
            for _step in range(6):
                ai_msg = llm_with_tools.invoke(messages)
                messages.append(ai_msg)
                model_name = (
                    getattr(ai_msg, "response_metadata", {}).get("model_name")
                    or model_name
                )
                tool_calls = getattr(ai_msg, "tool_calls", None) or []
                if not tool_calls:
                    raw_content = getattr(ai_msg, "content", "")
                    if isinstance(raw_content, list):
                        final_ai_text = "\n".join(
                            str(block.get("text", ""))
                            for block in raw_content
                            if isinstance(block, dict)
                        )
                    else:
                        final_ai_text = str(raw_content)
                    break

                for call in tool_calls:
                    t_name = str(call.get("name", ""))
                    t_args = call.get("args") or {}
                    t_id = str(call.get("id", str(uuid.uuid4())))
                    selected = tool_map.get(t_name)
                    if selected is None:
                        output = json.dumps({"error": f"Unknown tool '{t_name}'"})
                        tool_trace.append(
                            ToolExecutionTrace(
                                tool_name=t_name,
                                arguments=t_args if isinstance(t_args, dict) else {},
                                status="rejected",
                                summary="Rejected unknown tool request.",
                            )
                        )
                    else:
                        try:
                            output = str(selected.invoke(t_args))
                            tool_trace.append(
                                ToolExecutionTrace(
                                    tool_name=t_name,
                                    arguments=t_args if isinstance(t_args, dict) else {},
                                    status="completed",
                                    summary=f"Executed {t_name} safely.",
                                )
                            )
                        except Exception as tool_exc:
                            output = json.dumps({"error": str(tool_exc)})
                            tool_trace.append(
                                ToolExecutionTrace(
                                    tool_name=t_name,
                                    arguments=t_args if isinstance(t_args, dict) else {},
                                    status="error",
                                    summary=f"Tool failed safely: {type(tool_exc).__name__}",
                                )
                            )
                    messages.append(ToolMessage(content=output, tool_call_id=t_id))
            else:
                final_ai_text = json.dumps(
                    {
                        "summary": "Investigation reached maximum controlled tool steps.",
                        "observed_evidence": [],
                        "ai_hypotheses": [],
                        "correlated_activity": [],
                        "knowledge_references": [],
                        "recommended_actions": [],
                    }
                )
        except ClaudeConfigurationError:
            raise
        except Exception as exc:
            exc_name = type(exc).__name__
            logger.error("AI investigation agent failed (%s).", exc_name)
            if "ratelimit" in exc_name.lower():
                raise ClaudeRateLimitError(
                    "Claude AI rate limit reached during investigation."
                ) from None
            if "auth" in exc_name.lower():
                raise ClaudeConfigurationError(
                    "Claude AI authentication failed. Verify ANTHROPIC_API_KEY configuration."
                ) from None
            raise ClaudeUpstreamError(
                "AI investigation failed due to an upstream model error."
            ) from None

        parsed = _extract_json_block(final_ai_text)
        raw_actions = parsed.get("recommended_actions", [])
        actions: list[ProposedDefensiveAction] = []
        if isinstance(raw_actions, list):
            for item in raw_actions:
                if isinstance(item, dict) and item.get("action"):
                    actions.append(
                        ProposedDefensiveAction(
                            action=str(item["action"]),
                            priority=str(item.get("priority", "medium")).lower(),
                            rationale=str(item.get("rationale", "Defensive review recommended.")),
                            requires_human_approval=True,
                        )
                    )
                elif isinstance(item, str) and item.strip():
                    actions.append(
                        ProposedDefensiveAction(
                            action=item.strip(),
                            priority="medium",
                            rationale="Defensive review recommended.",
                            requires_human_approval=True,
                        )
                    )

        investigation_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        report = InvestigationReportResponse(
            investigation_id=investigation_id,
            target_type=target_type,
            target_id=target_id,
            initiated_by=initiated_by,
            summary=str(parsed.get("summary", "Investigation completed.")),
            observed_evidence=[str(x) for x in parsed.get("observed_evidence", [])],
            ai_hypotheses=[str(x) for x in parsed.get("ai_hypotheses", [])],
            correlated_activity=[str(x) for x in parsed.get("correlated_activity", [])],
            knowledge_references=[str(x) for x in parsed.get("knowledge_references", [])],
            recommended_actions=actions,
            supporting_threat_ids=sorted(supporting_threat_ids),
            supporting_log_ids=sorted(supporting_log_ids),
            tool_trace=tool_trace,
            model=model_name,
            human_approval_required=True,
            created_at=now,
        )

        try:
            self._collection.insert_one(report.model_dump())
            if target_type == InvestigationTargetType.INCIDENT:
                incident_repo.attach_investigation(
                    target_id,
                    investigation_id=investigation_id,
                    actor=initiated_by,
                    summary=f"AI investigation {investigation_id} completed.",
                )
        except PyMongoError:
            raise InvestigationDatabaseError("Failed to store investigation report.") from None

        return report

    def list_investigations(self, *, limit: int = 30) -> list[InvestigationReportResponse]:
        """List stored AI investigation reports."""
        try:
            cursor = self._collection.find({}).sort("created_at", DESCENDING).limit(limit)
            results: list[InvestigationReportResponse] = []
            for doc in cursor:
                if doc.get("created_at") and doc["created_at"].tzinfo is None:
                    doc["created_at"] = doc["created_at"].replace(tzinfo=timezone.utc)
                results.append(InvestigationReportResponse.model_validate(doc))
            return results
        except PyMongoError:
            raise InvestigationDatabaseError("Failed to list investigations.") from None

    def get_investigation(
        self, investigation_id: str
    ) -> InvestigationReportResponse | None:
        """Retrieve a specific AI investigation report by UUID."""
        try:
            doc = self._collection.find_one({"investigation_id": investigation_id.strip()})
        except PyMongoError:
            raise InvestigationDatabaseError("Failed to retrieve investigation.") from None
        if doc is None:
            return None
        if doc.get("created_at") and doc["created_at"].tzinfo is None:
            doc["created_at"] = doc["created_at"].replace(tzinfo=timezone.utc)
        return InvestigationReportResponse.model_validate(doc)
