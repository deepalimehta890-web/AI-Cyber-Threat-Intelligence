"""MongoDB repository for managing security incidents, notes, timelines, and audit logs."""

from datetime import datetime, timezone
import logging
import re
from typing import Any
import uuid

from bson import ObjectId
from pymongo import DESCENDING, ReturnDocument
from pymongo.collection import Collection
from pymongo.database import Database
from pymongo.errors import PyMongoError

from app.database.mongodb import MongoDBConnectionError, get_database
from app.schemas.incident import (
    IncidentAuditEntry,
    IncidentCreateRequest,
    IncidentNote,
    IncidentPriority,
    IncidentResponse,
    IncidentSeverity,
    IncidentStatus,
    IncidentTimelineEntry,
    IncidentUpdateRequest,
)
from app.schemas.threat import ThreatEventResponse, ThreatSeverity

logger: logging.Logger = logging.getLogger(__name__)

INCIDENTS_COLLECTION_NAME: str = "incidents"


class IncidentRepositoryError(RuntimeError):
    """Raised when incident persistence or query operations fail."""


def _map_threat_severity_to_priority(severity: ThreatSeverity) -> IncidentPriority:
    if severity == ThreatSeverity.CRITICAL:
        return IncidentPriority.P1
    if severity == ThreatSeverity.HIGH:
        return IncidentPriority.P2
    if severity == ThreatSeverity.MEDIUM:
        return IncidentPriority.P3
    return IncidentPriority.P4


class IncidentRepository:
    """Data-access layer for the MongoDB `incidents` collection."""

    def __init__(self, database: Database[dict[str, Any]] | None = None) -> None:
        self._database: Database[dict[str, Any]] | None = database

    @property
    def _collection(self) -> Collection[dict[str, Any]]:
        try:
            target_db = self._database if self._database is not None else get_database()
        except MongoDBConnectionError:
            raise IncidentRepositoryError("MongoDB database is unavailable.") from None
        return target_db[INCIDENTS_COLLECTION_NAME]

    @staticmethod
    def _parse_object_id(incident_id: str) -> ObjectId | None:
        if not isinstance(incident_id, str):
            return None
        cleaned = incident_id.strip()
        if not cleaned or not ObjectId.is_valid(cleaned):
            return None
        return ObjectId(cleaned)

    @staticmethod
    def _ensure_utc(value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @classmethod
    def _to_response(cls, doc: dict[str, Any]) -> IncidentResponse:
        return IncidentResponse.model_validate(
            {
                "id": str(doc["_id"]),
                "title": doc["title"],
                "description": doc["description"],
                "severity": doc["severity"],
                "priority": doc["priority"],
                "status": doc["status"],
                "owner_email": doc.get("owner_email"),
                "created_by": doc["created_by"],
                "related_threat_ids": doc.get("related_threat_ids", []),
                "related_log_ids": doc.get("related_log_ids", []),
                "investigation_ids": doc.get("investigation_ids", []),
                "notes": doc.get("notes", []),
                "timeline": doc.get("timeline", []),
                "audit_history": doc.get("audit_history", []),
                "resolution_summary": doc.get("resolution_summary"),
                "created_at": cls._ensure_utc(doc["created_at"]),
                "updated_at": cls._ensure_utc(doc["updated_at"]),
                "closed_at": cls._ensure_utc(doc.get("closed_at")),
            }
        )

    def create_incident(
        self,
        payload: IncidentCreateRequest,
        *,
        created_by: str,
    ) -> IncidentResponse:
        """Create a new security incident with initial timeline and audit entries."""
        now = datetime.now(timezone.utc)
        doc: dict[str, Any] = {
            "title": payload.title.strip(),
            "description": payload.description.strip(),
            "severity": payload.severity.value,
            "priority": payload.priority.value,
            "status": IncidentStatus.OPEN.value,
            "owner_email": payload.owner_email.strip() if payload.owner_email else None,
            "created_by": created_by,
            "related_threat_ids": list(dict.fromkeys(payload.related_threat_ids)),
            "related_log_ids": list(dict.fromkeys(payload.related_log_ids)),
            "investigation_ids": [],
            "notes": [],
            "timeline": [
                IncidentTimelineEntry(
                    timestamp=now,
                    actor=created_by,
                    event_type="incident_created",
                    summary=f"Incident created with severity={payload.severity.value}, priority={payload.priority.value}.",
                ).model_dump()
            ],
            "audit_history": [
                IncidentAuditEntry(
                    timestamp=now,
                    actor=created_by,
                    action="create",
                    changes={
                        "status": IncidentStatus.OPEN.value,
                        "severity": payload.severity.value,
                        "priority": payload.priority.value,
                    },
                ).model_dump()
            ],
            "resolution_summary": None,
            "created_at": now,
            "updated_at": now,
            "closed_at": None,
        }

        try:
            result = self._collection.insert_one(doc)
        except PyMongoError as exc:
            logger.error("Failed to create incident (%s).", type(exc).__name__)
            raise IncidentRepositoryError("Failed to create incident.") from None

        doc["_id"] = result.inserted_id
        return self._to_response(doc)

    def create_from_threat(
        self,
        threat: ThreatEventResponse,
        *,
        created_by: str,
        title_override: str | None = None,
        priority_override: IncidentPriority | None = None,
        owner_email: str | None = None,
        note: str | None = None,
    ) -> IncidentResponse:
        """Create an incident pre-populated from a detected threat event."""
        priority = priority_override or _map_threat_severity_to_priority(threat.severity)
        severity = IncidentSeverity(threat.severity.value)
        payload = IncidentCreateRequest(
            title=title_override.strip() if title_override else f"Incident: {threat.title}",
            description=threat.description,
            severity=severity,
            priority=priority,
            owner_email=owner_email,
            related_threat_ids=[threat.id],
            related_log_ids=list(threat.related_log_ids),
        )
        incident = self.create_incident(payload, created_by=created_by)
        if note and note.strip():
            updated = self.add_note(incident.id, content=note.strip(), actor=created_by)
            if updated is not None:
                return updated
        return incident

    def list_incidents(
        self,
        *,
        page: int = 1,
        page_size: int = 20,
        status: IncidentStatus | None = None,
        severity: IncidentSeverity | None = None,
        priority: IncidentPriority | None = None,
        search: str | None = None,
    ) -> tuple[list[IncidentResponse], int]:
        """List incidents with filtering and pagination."""
        query: dict[str, Any] = {}
        if status:
            query["status"] = status.value
        if severity:
            query["severity"] = severity.value
        if priority:
            query["priority"] = priority.value
        if search and search.strip():
            escaped = re.escape(search.strip())
            regex = {"$regex": escaped, "$options": "i"}
            query["$or"] = [
                {"title": regex},
                {"description": regex},
                {"owner_email": regex},
            ]

        collection = self._collection
        skip = (page - 1) * page_size
        try:
            total = collection.count_documents(query)
            cursor = (
                collection.find(query)
                .sort("created_at", DESCENDING)
                .skip(skip)
                .limit(page_size)
            )
            return [self._to_response(doc) for doc in cursor], total
        except PyMongoError as exc:
            logger.error("Failed to list incidents (%s).", type(exc).__name__)
            raise IncidentRepositoryError("Failed to retrieve incidents.") from None

    def get_by_id(self, incident_id: str) -> IncidentResponse | None:
        """Fetch a single incident by ObjectId."""
        oid = self._parse_object_id(incident_id)
        if oid is None:
            return None
        try:
            doc = self._collection.find_one({"_id": oid})
        except PyMongoError as exc:
            logger.error("Failed to fetch incident (%s).", type(exc).__name__)
            raise IncidentRepositoryError("Failed to retrieve incident.") from None
        return self._to_response(doc) if doc is not None else None

    def update_incident(
        self,
        incident_id: str,
        payload: IncidentUpdateRequest,
        *,
        actor: str,
    ) -> IncidentResponse | None:
        """Update incident status, severity, priority, ownership, or summary with audit trail."""
        oid = self._parse_object_id(incident_id)
        if oid is None:
            return None

        collection = self._collection
        try:
            existing = collection.find_one({"_id": oid})
            if existing is None:
                return None

            now = datetime.now(timezone.utc)
            set_fields: dict[str, Any] = {"updated_at": now}
            changes: dict[str, Any] = {}

            if payload.status is not None and payload.status.value != existing.get("status"):
                changes["status"] = {"from": existing.get("status"), "to": payload.status.value}
                set_fields["status"] = payload.status.value
                if payload.status in (IncidentStatus.CLOSED, IncidentStatus.RESOLVED):
                    set_fields["closed_at"] = now
                else:
                    set_fields["closed_at"] = None

            if payload.severity is not None and payload.severity.value != existing.get("severity"):
                changes["severity"] = {"from": existing.get("severity"), "to": payload.severity.value}
                set_fields["severity"] = payload.severity.value

            if payload.priority is not None and payload.priority.value != existing.get("priority"):
                changes["priority"] = {"from": existing.get("priority"), "to": payload.priority.value}
                set_fields["priority"] = payload.priority.value

            if payload.owner_email is not None:
                cleaned_owner = payload.owner_email.strip() or None
                if cleaned_owner != existing.get("owner_email"):
                    changes["owner_email"] = {"from": existing.get("owner_email"), "to": cleaned_owner}
                    set_fields["owner_email"] = cleaned_owner

            if payload.resolution_summary is not None:
                cleaned_summary = payload.resolution_summary.strip() or None
                if cleaned_summary != existing.get("resolution_summary"):
                    changes["resolution_summary"] = "updated"
                    set_fields["resolution_summary"] = cleaned_summary

            if not changes:
                return self._to_response(existing)

            timeline_entry = IncidentTimelineEntry(
                timestamp=now,
                actor=actor,
                event_type="incident_updated",
                summary="Updated: " + ", ".join(sorted(changes.keys())),
            ).model_dump()
            audit_entry = IncidentAuditEntry(
                timestamp=now,
                actor=actor,
                action="update",
                changes=changes,
            ).model_dump()

            updated = collection.find_one_and_update(
                {"_id": oid},
                {
                    "$set": set_fields,
                    "$push": {
                        "timeline": timeline_entry,
                        "audit_history": audit_entry,
                    },
                },
                return_document=ReturnDocument.AFTER,
            )
        except PyMongoError as exc:
            logger.error("Failed to update incident (%s).", type(exc).__name__)
            raise IncidentRepositoryError("Failed to update incident.") from None

        return self._to_response(updated) if updated is not None else None

    def add_note(
        self, incident_id: str, *, content: str, actor: str
    ) -> IncidentResponse | None:
        """Append an analyst note and record timeline/audit entries."""
        oid = self._parse_object_id(incident_id)
        if oid is None:
            return None

        now = datetime.now(timezone.utc)
        note_entry = IncidentNote(
            id=str(uuid.uuid4()),
            author=actor,
            content=content.strip(),
            created_at=now,
        ).model_dump()
        timeline_entry = IncidentTimelineEntry(
            timestamp=now,
            actor=actor,
            event_type="note_added",
            summary=f"Analyst note added by {actor}.",
        ).model_dump()
        audit_entry = IncidentAuditEntry(
            timestamp=now,
            actor=actor,
            action="add_note",
            changes={"note_id": note_entry["id"]},
        ).model_dump()

        try:
            updated = self._collection.find_one_and_update(
                {"_id": oid},
                {
                    "$set": {"updated_at": now},
                    "$push": {
                        "notes": note_entry,
                        "timeline": timeline_entry,
                        "audit_history": audit_entry,
                    },
                },
                return_document=ReturnDocument.AFTER,
            )
        except PyMongoError as exc:
            logger.error("Failed to add incident note (%s).", type(exc).__name__)
            raise IncidentRepositoryError("Failed to add incident note.") from None

        return self._to_response(updated) if updated is not None else None

    def attach_investigation(
        self, incident_id: str, *, investigation_id: str, actor: str, summary: str
    ) -> IncidentResponse | None:
        """Link a completed AI investigation report to an incident."""
        oid = self._parse_object_id(incident_id)
        if oid is None:
            return None

        now = datetime.now(timezone.utc)
        timeline_entry = IncidentTimelineEntry(
            timestamp=now,
            actor=actor,
            event_type="ai_investigation",
            summary=summary,
        ).model_dump()
        audit_entry = IncidentAuditEntry(
            timestamp=now,
            actor=actor,
            action="attach_investigation",
            changes={"investigation_id": investigation_id},
        ).model_dump()

        try:
            updated = self._collection.find_one_and_update(
                {"_id": oid},
                {
                    "$set": {"updated_at": now},
                    "$addToSet": {"investigation_ids": investigation_id},
                    "$push": {
                        "timeline": timeline_entry,
                        "audit_history": audit_entry,
                    },
                },
                return_document=ReturnDocument.AFTER,
            )
        except PyMongoError as exc:
            logger.error("Failed to attach investigation (%s).", type(exc).__name__)
            raise IncidentRepositoryError("Failed to attach investigation.") from None

        return self._to_response(updated) if updated is not None else None
