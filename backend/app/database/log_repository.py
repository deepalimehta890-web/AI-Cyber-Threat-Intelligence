"""MongoDB storage repository for validated and normalized security logs."""

from collections.abc import Sequence
from datetime import datetime, timezone
from enum import StrEnum
import logging
import re
from typing import Any

from bson import ObjectId
from pydantic import BaseModel, ConfigDict, Field
from pymongo import DESCENDING
from pymongo.collection import Collection
from pymongo.database import Database
from pymongo.errors import BulkWriteError, PyMongoError

from app.database.mongodb import MongoDBConnectionError, get_database
from app.schemas.log import NormalizedSecurityLog, SecurityLogResponse

logger: logging.Logger = logging.getLogger(__name__)

SECURITY_LOGS_COLLECTION_NAME: str = "security_logs"


class LogStorageStatus(StrEnum):
    """Outcome status for a security log persistence operation."""

    STORED = "stored"
    EMPTY = "empty"


class LogStorageError(RuntimeError):
    """Base exception raised when persisting security logs fails."""


class LogStorageConnectionError(LogStorageError):
    """Raised when the MongoDB database connection is unavailable."""


class LogStorageInsertError(LogStorageError):
    """Raised when inserting normalized security logs into MongoDB fails."""


class LogStorageResult(BaseModel):
    """Summary returned after storing validated security logs in MongoDB."""

    model_config = ConfigDict(extra="forbid")

    status: LogStorageStatus
    collection: str = SECURITY_LOGS_COLLECTION_NAME
    received_count: int = Field(..., ge=0)
    stored_count: int = Field(..., ge=0)
    inserted_ids: list[str] = Field(default_factory=list)


class SecurityLogRepository:
    """Data-access layer for persisting normalized logs in `security_logs`."""

    def __init__(self, database: Database[dict[str, Any]] | None = None) -> None:
        """Initialize the repository with an optional injected database handle."""
        self._database: Database[dict[str, Any]] | None = database

    @property
    def _collection(self) -> Collection[dict[str, Any]]:
        """Resolve the `security_logs` collection from the active MongoDB manager."""
        try:
            target_db: Database[dict[str, Any]] = (
                self._database if self._database is not None else get_database()
            )
        except MongoDBConnectionError:
            logger.error("MongoDB database unavailable during security log storage.")
            raise LogStorageConnectionError(
                "MongoDB database is unavailable for security log storage."
            ) from None
        return target_db[SECURITY_LOGS_COLLECTION_NAME]

    @staticmethod
    def _serialize_log(
        log: NormalizedSecurityLog, ingested_at: datetime
    ) -> dict[str, Any]:
        """Convert a NormalizedSecurityLog model into a BSON-ready MongoDB document."""
        document: dict[str, Any] = log.model_dump()
        document["severity"] = log.severity.value
        document["ingested_at"] = ingested_at
        return document

    def store_log(self, log: NormalizedSecurityLog) -> LogStorageResult:
        """Persist a single validated normalized security log record."""
        if not isinstance(log, NormalizedSecurityLog):
            raise TypeError("log must be a NormalizedSecurityLog instance.")
        return self.store_logs([log])

    def store_logs(self, logs: Sequence[NormalizedSecurityLog]) -> LogStorageResult:
        """Bulk-insert validated normalized security logs into `security_logs`."""
        received_count: int = len(logs)
        if received_count == 0:
            return LogStorageResult(
                status=LogStorageStatus.EMPTY,
                collection=SECURITY_LOGS_COLLECTION_NAME,
                received_count=0,
                stored_count=0,
                inserted_ids=[],
            )

        for index, log in enumerate(logs):
            if not isinstance(log, NormalizedSecurityLog):
                raise TypeError(
                    f"Record at index {index} must be a NormalizedSecurityLog instance."
                )

        collection: Collection[dict[str, Any]] = self._collection
        ingested_at: datetime = datetime.now(timezone.utc)
        documents: list[dict[str, Any]] = [
            self._serialize_log(log, ingested_at) for log in logs
        ]

        try:
            # ordered=True prevents partial silent drops; all records succeed or raise clearly.
            insert_result = collection.insert_many(documents, ordered=True)
        except BulkWriteError as exc:
            # Never log raw PyMongo BulkWriteError details, which may echo document payloads.
            logger.error(
                "MongoDB bulk write failed while storing %d security log(s) into '%s' (%s).",
                received_count,
                SECURITY_LOGS_COLLECTION_NAME,
                type(exc).__name__,
            )
            raise LogStorageInsertError(
                "Failed to store security logs in MongoDB due to a bulk write error."
            ) from None
        except PyMongoError as exc:
            logger.error(
                "MongoDB error while storing %d security log(s) into '%s' (%s).",
                received_count,
                SECURITY_LOGS_COLLECTION_NAME,
                type(exc).__name__,
            )
            raise LogStorageInsertError(
                "Failed to store security logs in MongoDB."
            ) from None

        inserted_ids: list[str] = [str(oid) for oid in insert_result.inserted_ids]
        stored_count: int = len(inserted_ids)
        if stored_count != received_count:
            logger.error(
                "MongoDB insert count mismatch in '%s': expected %d, stored %d.",
                SECURITY_LOGS_COLLECTION_NAME,
                received_count,
                stored_count,
            )
            raise LogStorageInsertError(
                "MongoDB did not confirm storage for all security log records."
            )

        logger.info(
            "Stored %d security log record(s) in '%s'.",
            stored_count,
            SECURITY_LOGS_COLLECTION_NAME,
        )
        return LogStorageResult(
            status=LogStorageStatus.STORED,
            collection=SECURITY_LOGS_COLLECTION_NAME,
            received_count=received_count,
            stored_count=stored_count,
            inserted_ids=inserted_ids,
        )

    @staticmethod
    def _to_log_response(document: dict[str, Any]) -> SecurityLogResponse:
        """Convert a MongoDB `security_logs` document into SecurityLogResponse."""
        timestamp: datetime = document["timestamp"]
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        ingested_at: datetime = document.get("ingested_at") or timestamp
        if ingested_at.tzinfo is None:
            ingested_at = ingested_at.replace(tzinfo=timezone.utc)

        return SecurityLogResponse.model_validate(
            {
                "id": str(document["_id"]),
                "timestamp": timestamp,
                "source": document["source"],
                "event_type": document["event_type"],
                "severity": document["severity"],
                "source_ip": document["source_ip"],
                "destination_ip": document.get("destination_ip"),
                "username": document.get("username"),
                "action": document.get("action"),
                "status": document.get("status"),
                "message": document["message"],
                "raw_event": document["raw_event"],
                "metadata": document.get("metadata"),
                "ingested_at": ingested_at,
            }
        )

    def list_logs(
        self,
        *,
        page: int = 1,
        page_size: int = 25,
        severity: str | None = None,
        source: str | None = None,
        event_type: str | None = None,
        source_ip: str | None = None,
        search: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> tuple[list[SecurityLogResponse], int]:
        """List stored security logs with filtering and pagination."""
        query: dict[str, Any] = {}
        if severity:
            query["severity"] = severity.strip().lower()
        if source:
            query["source"] = source.strip()
        if event_type:
            query["event_type"] = event_type.strip()
        if source_ip:
            query["source_ip"] = source_ip.strip()
        if start_time or end_time:
            ts_filter: dict[str, Any] = {}
            if start_time:
                ts_filter["$gte"] = start_time
            if end_time:
                ts_filter["$lte"] = end_time
            query["timestamp"] = ts_filter
        if search and search.strip():
            escaped = re.escape(search.strip())
            regex = {"$regex": escaped, "$options": "i"}
            query["$or"] = [
                {"message": regex},
                {"source": regex},
                {"event_type": regex},
                {"source_ip": regex},
                {"username": regex},
            ]

        collection = self._collection
        skip: int = (page - 1) * page_size
        try:
            total: int = collection.count_documents(query)
            cursor = (
                collection.find(query)
                .sort("timestamp", DESCENDING)
                .skip(skip)
                .limit(page_size)
            )
            items = [self._to_log_response(doc) for doc in cursor]
            return items, total
        except PyMongoError as exc:
            logger.error("Failed to query security logs (%s).", type(exc).__name__)
            raise LogStorageError("Failed to retrieve security logs.") from None

    def get_logs_by_ids(self, log_ids: Sequence[str]) -> list[SecurityLogResponse]:
        """Retrieve security logs matching a list of string ObjectIds."""
        object_ids: list[ObjectId] = [
            ObjectId(lid.strip())
            for lid in log_ids
            if isinstance(lid, str) and ObjectId.is_valid(lid.strip())
        ]
        if not object_ids:
            return []

        try:
            cursor = (
                self._collection.find({"_id": {"$in": object_ids}})
                .sort("timestamp", DESCENDING)
            )
            return [self._to_log_response(doc) for doc in cursor]
        except PyMongoError as exc:
            logger.error("Failed to fetch security logs by ID (%s).", type(exc).__name__)
            raise LogStorageError("Failed to retrieve security logs.") from None

    def fetch_recent_logs(
        self,
        *,
        limit: int = 2000,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> list[SecurityLogResponse]:
        """Fetch stored logs for detection or analytics processing."""
        query: dict[str, Any] = {}
        if start_time or end_time:
            ts_filter: dict[str, Any] = {}
            if start_time:
                ts_filter["$gte"] = start_time
            if end_time:
                ts_filter["$lte"] = end_time
            query["timestamp"] = ts_filter

        try:
            cursor = (
                self._collection.find(query)
                .sort("timestamp", DESCENDING)
                .limit(limit)
            )
            return [self._to_log_response(doc) for doc in cursor]
        except PyMongoError as exc:
            logger.error("Failed to fetch security logs (%s).", type(exc).__name__)
            raise LogStorageError("Failed to retrieve security logs.") from None
