"""MongoDB repository for storing and querying detected threat events."""

from datetime import datetime, timezone
import logging
import re
from typing import Any

from bson import ObjectId
from pymongo import DESCENDING, ReturnDocument
from pymongo.collection import Collection
from pymongo.database import Database
from pymongo.errors import PyMongoError

from app.database.mongodb import MongoDBConnectionError, get_database
from app.schemas.threat import (
    DetectionMethod,
    ThreatEventCreate,
    ThreatEventResponse,
    ThreatHistoryEntry,
    ThreatSeverity,
    ThreatStatisticsResponse,
    ThreatStatus,
)

logger: logging.Logger = logging.getLogger(__name__)

THREAT_EVENTS_COLLECTION_NAME: str = "threat_events"


class ThreatRepositoryError(RuntimeError):
    """Raised when threat_events persistence or query operations fail."""


class ThreatRepository:
    """Data-access layer for the MongoDB `threat_events` collection."""

    def __init__(self, database: Database[dict[str, Any]] | None = None) -> None:
        self._database: Database[dict[str, Any]] | None = database

    @property
    def _collection(self) -> Collection[dict[str, Any]]:
        try:
            target_db: Database[dict[str, Any]] = (
                self._database if self._database is not None else get_database()
            )
        except MongoDBConnectionError:
            raise ThreatRepositoryError("MongoDB database is unavailable.") from None
        return target_db[THREAT_EVENTS_COLLECTION_NAME]

    @staticmethod
    def _parse_object_id(threat_id: str) -> ObjectId | None:
        if not isinstance(threat_id, str):
            return None
        cleaned = threat_id.strip()
        if not cleaned or not ObjectId.is_valid(cleaned):
            return None
        return ObjectId(cleaned)

    @staticmethod
    def _ensure_utc(value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @classmethod
    def _to_response(cls, doc: dict[str, Any]) -> ThreatEventResponse:
        return ThreatEventResponse.model_validate(
            {
                "id": str(doc["_id"]),
                "fingerprint": doc["fingerprint"],
                "title": doc["title"],
                "threat_type": doc["threat_type"],
                "detection_method": doc["detection_method"],
                "severity": doc["severity"],
                "status": doc["status"],
                "risk_score": doc["risk_score"],
                "confidence": doc["confidence"],
                "source_ip": doc.get("source_ip"),
                "username": doc.get("username"),
                "description": doc["description"],
                "reasons": doc.get("reasons", []),
                "related_log_ids": doc.get("related_log_ids", []),
                "occurrence_count": doc.get("occurrence_count", 1),
                "window_start": cls._ensure_utc(doc["window_start"]),
                "window_end": cls._ensure_utc(doc["window_end"]),
                "detected_at": cls._ensure_utc(doc["detected_at"]),
                "last_seen": cls._ensure_utc(doc["last_seen"]),
                "anomaly_score": doc.get("anomaly_score"),
                "explainability": doc.get("explainability", []),
                "history": doc.get("history", []),
                "metadata": doc.get("metadata", {}),
            }
        )

    def upsert_threats(
        self, threats: list[ThreatEventCreate], *, actor: str = "system"
    ) -> tuple[list[ThreatEventResponse], int, int]:
        """Persist threats with fingerprint deduplication; returns (items, new_count, dedup_count)."""
        if not threats:
            return [], 0, 0

        collection = self._collection
        now = datetime.now(timezone.utc)
        stored_items: list[ThreatEventResponse] = []
        new_count = 0
        dedup_count = 0

        for threat in threats:
            initial_history = ThreatHistoryEntry(
                timestamp=now,
                actor=actor,
                action="detected",
                new_status=ThreatStatus.OPEN,
                note=f"Detected via {threat.detection_method.value}",
            ).model_dump()

            on_insert_doc: dict[str, Any] = {
                "fingerprint": threat.fingerprint,
                "title": threat.title,
                "threat_type": threat.threat_type,
                "detection_method": threat.detection_method.value,
                "severity": threat.severity.value,
                "status": ThreatStatus.OPEN.value,
                "confidence": threat.confidence,
                "source_ip": threat.source_ip,
                "username": threat.username,
                "description": threat.description,
                "reasons": threat.reasons,
                "window_start": threat.window_start,
                "window_end": threat.window_end,
                "detected_at": now,
                "anomaly_score": threat.anomaly_score,
                "explainability": [c.model_dump() for c in threat.explainability],
                "history": [initial_history],
                "metadata": threat.metadata,
            }

            try:
                existing = collection.find_one({"fingerprint": threat.fingerprint})
                if existing is None:
                    doc_to_insert = {
                        **on_insert_doc,
                        "risk_score": threat.risk_score,
                        "related_log_ids": list(dict.fromkeys(threat.related_log_ids)),
                        "occurrence_count": 1,
                        "last_seen": now,
                    }
                    result = collection.insert_one(doc_to_insert)
                    doc_to_insert["_id"] = result.inserted_id
                    stored_items.append(self._to_response(doc_to_insert))
                    new_count += 1
                else:
                    merged_logs = list(
                        dict.fromkeys(
                            [*existing.get("related_log_ids", []), *threat.related_log_ids]
                        )
                    )
                    updated_risk = max(int(existing.get("risk_score", 0)), threat.risk_score)
                    updated_doc = collection.find_one_and_update(
                        {"_id": existing["_id"]},
                        {
                            "$set": {
                                "last_seen": now,
                                "risk_score": updated_risk,
                                "related_log_ids": merged_logs,
                            },
                            "$inc": {"occurrence_count": 1},
                        },
                        return_document=ReturnDocument.AFTER,
                    )
                    if updated_doc is not None:
                        stored_items.append(self._to_response(updated_doc))
                        dedup_count += 1
            except PyMongoError as exc:
                logger.error("Failed to persist threat event (%s).", type(exc).__name__)
                raise ThreatRepositoryError("Failed to store threat events.") from None

        return stored_items, new_count, dedup_count

    def list_threats(
        self,
        *,
        page: int = 1,
        page_size: int = 20,
        severity: ThreatSeverity | str | None = None,
        status: ThreatStatus | str | None = None,
        threat_type: str | None = None,
        detection_method: DetectionMethod | str | None = None,
        search: str | None = None,
    ) -> tuple[list[ThreatEventResponse], int]:
        """List detected threats with pagination and filters."""
        query: dict[str, Any] = {}
        if severity:
            query["severity"] = ThreatSeverity(severity).value
        if status:
            query["status"] = ThreatStatus(status).value
        if threat_type:
            query["threat_type"] = threat_type.strip()
        if detection_method:
            query["detection_method"] = DetectionMethod(detection_method).value
        if search and search.strip():
            escaped = re.escape(search.strip())
            regex = {"$regex": escaped, "$options": "i"}
            query["$or"] = [
                {"title": regex},
                {"description": regex},
                {"source_ip": regex},
                {"threat_type": regex},
                {"username": regex},
            ]

        collection = self._collection
        skip = (page - 1) * page_size
        try:
            total = collection.count_documents(query)
            cursor = (
                collection.find(query)
                .sort("detected_at", DESCENDING)
                .skip(skip)
                .limit(page_size)
            )
            items = [self._to_response(doc) for doc in cursor]
            return items, total
        except PyMongoError as exc:
            logger.error("Failed to list threat events (%s).", type(exc).__name__)
            raise ThreatRepositoryError("Failed to retrieve threat events.") from None

    def get_by_id(self, threat_id: str) -> ThreatEventResponse | None:
        """Retrieve a single threat event by MongoDB ObjectId."""
        oid = self._parse_object_id(threat_id)
        if oid is None:
            return None
        try:
            doc = self._collection.find_one({"_id": oid})
        except PyMongoError as exc:
            logger.error("Failed to retrieve threat event (%s).", type(exc).__name__)
            raise ThreatRepositoryError("Failed to retrieve threat event.") from None
        return self._to_response(doc) if doc is not None else None

    def update_status(
        self,
        threat_id: str,
        new_status: ThreatStatus,
        *,
        actor: str,
        note: str | None = None,
    ) -> ThreatEventResponse | None:
        """Update a threat event status and append an audit history entry."""
        oid = self._parse_object_id(threat_id)
        if oid is None:
            return None

        collection = self._collection
        try:
            existing = collection.find_one({"_id": oid})
            if existing is None:
                return None

            prev_status = ThreatStatus(existing["status"])
            history_entry = ThreatHistoryEntry(
                timestamp=datetime.now(timezone.utc),
                actor=actor,
                action="status_updated",
                previous_status=prev_status,
                new_status=new_status,
                note=note,
            ).model_dump()

            updated = collection.find_one_and_update(
                {"_id": oid},
                {
                    "$set": {"status": new_status.value, "last_seen": datetime.now(timezone.utc)},
                    "$push": {"history": history_entry},
                },
                return_document=ReturnDocument.AFTER,
            )
        except PyMongoError as exc:
            logger.error("Failed to update threat status (%s).", type(exc).__name__)
            raise ThreatRepositoryError("Failed to update threat status.") from None

        return self._to_response(updated) if updated is not None else None

    def get_statistics(self) -> ThreatStatisticsResponse:
        """Compute summary counts across stored threat events."""
        try:
            docs = list(self._collection.find({}))
        except PyMongoError as exc:
            logger.error("Failed to aggregate threat statistics (%s).", type(exc).__name__)
            raise ThreatRepositoryError("Failed to compute threat statistics.") from None

        if not docs:
            return ThreatStatisticsResponse()

        by_severity: dict[str, int] = {s.value: 0 for s in ThreatSeverity}
        by_status: dict[str, int] = {s.value: 0 for s in ThreatStatus}
        by_type: dict[str, int] = {}
        by_method: dict[str, int] = {}
        total_risk = 0

        for doc in docs:
            sev = str(doc.get("severity", "low"))
            st = str(doc.get("status", "open"))
            ttype = str(doc.get("threat_type", "unknown"))
            method = str(doc.get("detection_method", "rule_based"))
            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_status[st] = by_status.get(st, 0) + 1
            by_type[ttype] = by_type.get(ttype, 0) + 1
            by_method[method] = by_method.get(method, 0) + 1
            total_risk += int(doc.get("risk_score", 0))

        return ThreatStatisticsResponse(
            total_threats=len(docs),
            open_threats=by_status.get(ThreatStatus.OPEN.value, 0)
            + by_status.get(ThreatStatus.INVESTIGATING.value, 0),
            average_risk_score=round(total_risk / len(docs), 2),
            by_severity=by_severity,
            by_status=by_status,
            by_type=by_type,
            by_method=by_method,
        )

    def fetch_recent_threats(
        self,
        *,
        limit: int = 2000,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> list[ThreatEventResponse]:
        """Fetch stored threat events for analytics and correlation."""
        query: dict[str, Any] = {}
        if start_time or end_time:
            ts_filter: dict[str, Any] = {}
            if start_time:
                ts_filter["$gte"] = start_time
            if end_time:
                ts_filter["$lte"] = end_time
            query["detected_at"] = ts_filter

        try:
            cursor = self._collection.find(query).sort("detected_at", DESCENDING).limit(limit)
            return [self._to_response(doc) for doc in cursor]
        except PyMongoError as exc:
            logger.error("Failed to fetch threat events (%s).", type(exc).__name__)
            raise ThreatRepositoryError("Failed to retrieve threat events.") from None
