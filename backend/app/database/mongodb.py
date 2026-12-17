"""MongoDB connection manager using PyMongo with credential-safe error handling."""

import logging
import re
from typing import Any
from urllib.parse import urlsplit

import certifi
from pydantic import SecretStr
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.database import Database
from pymongo.errors import (
    ConfigurationError,
    ConnectionFailure,
    OperationFailure,
    PyMongoError,
    ServerSelectionTimeoutError,
)

from app.core.config import settings

logger: logging.Logger = logging.getLogger(__name__)

USERS_COLLECTION_NAME: str = "users"
USER_EMAIL_INDEX_NAME: str = "uq_users_email_normalized"

# Pattern to redact userinfo (`user:password@`) in MongoDB URIs if present in messages.
_MONGODB_USERINFO_PATTERN: re.Pattern[str] = re.compile(
    r"(mongodb(?:\+srv)?://)([^/@\s]+)@"
)


class MongoDBConnectionError(RuntimeError):
    """Raised when MongoDB configuration, connection, or ping operations fail."""


def _sanitize_error_message(exc: Exception, raw_uri: str | None = None) -> str:
    """Redact credentials and raw connection strings from exception text."""
    message: str = str(exc)
    message = _MONGODB_USERINFO_PATTERN.sub(r"\1***:***@", message)

    if raw_uri:
        message = message.replace(raw_uri, "[REDACTED_URI]")
        parsed = urlsplit(raw_uri)
        if parsed.password:
            message = message.replace(parsed.password, "[REDACTED]")
        if parsed.username:
            message = message.replace(parsed.username, "[REDACTED]")

    return message


class MongoDBManager:
    """Manages the lifecycle of a PyMongo client and target database handle."""

    def __init__(
        self,
        uri: SecretStr | str | None = None,
        database_name: str | None = None,
        server_selection_timeout_ms: int | None = None,
    ) -> None:
        """Initialize the manager without opening a network connection."""
        resolved_uri: SecretStr | str | None = (
            uri if uri is not None else settings.mongodb_uri
        )
        if isinstance(resolved_uri, str):
            self._uri: SecretStr | None = SecretStr(resolved_uri)
        else:
            self._uri = resolved_uri

        self._database_name: str | None = (
            database_name if database_name is not None else settings.mongodb_db_name
        )
        self._server_selection_timeout_ms: int = (
            server_selection_timeout_ms
            if server_selection_timeout_ms is not None
            else settings.mongodb_server_selection_timeout_ms
        )

        self._client: MongoClient[dict[str, Any]] | None = None
        self._database: Database[dict[str, Any]] | None = None

    @property
    def is_connected(self) -> bool:
        """Return True when both the client and database handle are initialized."""
        return self._client is not None and self._database is not None

    @property
    def client(self) -> MongoClient[dict[str, Any]]:
        """Return the active PyMongo client or raise if not connected."""
        if self._client is None:
            raise MongoDBConnectionError("MongoDB client is not connected.")
        return self._client

    @property
    def database(self) -> Database[dict[str, Any]]:
        """Return the active MongoDB database handle or raise if not connected."""
        if self._database is None:
            raise MongoDBConnectionError("MongoDB database is not connected.")
        return self._database

    def connect(self) -> Database[dict[str, Any]]:
        """Create a PyMongo client, verify connectivity with ping, and return the database."""
        if self._client is not None and self._database is not None:
            return self._database

        raw_uri: str = self._uri.get_secret_value().strip() if self._uri else ""
        db_name: str = self._database_name.strip() if self._database_name else ""

        if not raw_uri:
            raise MongoDBConnectionError(
                "MongoDB URI is not configured. Set MONGODB_URI in your environment."
            )
        if not db_name:
            raise MongoDBConnectionError(
                "MongoDB database name is not configured. Set MONGODB_DB_NAME in your environment."
            )

        client: MongoClient[dict[str, Any]] | None = None
        try:
            # Use certifi's public CA bundle so TLS verification remains strict even if SSL_CERT_FILE is overridden.
            client = MongoClient(
                raw_uri,
                serverSelectionTimeoutMS=self._server_selection_timeout_ms,
                tlsCAFile=certifi.where(),
            )
            # Force server selection and verify connectivity because MongoClient connects lazily.
            client.admin.command("ping")
            self._client = client
            self._database = client[db_name]
            logger.info("Connected to MongoDB database '%s'.", db_name)
            return self._database
        except ConfigurationError as exc:
            self._safe_close_client(client)
            logger.error(
                "Invalid MongoDB configuration: %s",
                _sanitize_error_message(exc, raw_uri),
            )
            # Suppress exception chaining (`from None`) so raw URIs/credentials cannot leak in tracebacks.
            raise MongoDBConnectionError(
                "Invalid MongoDB configuration. Verify MONGODB_URI and MONGODB_DB_NAME."
            ) from None
        except ServerSelectionTimeoutError as exc:
            self._safe_close_client(client)
            logger.error(
                "MongoDB server selection timed out: %s",
                _sanitize_error_message(exc, raw_uri),
            )
            raise MongoDBConnectionError(
                "Unable to reach MongoDB server within the configured timeout."
            ) from None
        except OperationFailure as exc:
            self._safe_close_client(client)
            logger.error(
                "MongoDB operation/authentication failure: %s",
                _sanitize_error_message(exc, raw_uri),
            )
            raise MongoDBConnectionError(
                "MongoDB authentication or command execution failed."
            ) from None
        except (ConnectionFailure, PyMongoError) as exc:
            self._safe_close_client(client)
            logger.error(
                "MongoDB connection failure: %s",
                _sanitize_error_message(exc, raw_uri),
            )
            raise MongoDBConnectionError(
                "Failed to connect to MongoDB."
            ) from None

    def ping(self) -> bool:
        """Ping the MongoDB server on an active connection and return True if healthy."""
        if self._client is None:
            raise MongoDBConnectionError("Cannot ping MongoDB before connecting.")

        raw_uri: str | None = self._uri.get_secret_value() if self._uri else None
        try:
            response: dict[str, Any] = self._client.admin.command("ping")
            return float(response.get("ok", 0)) == 1.0
        except PyMongoError as exc:
            logger.error(
                "MongoDB ping failed: %s",
                _sanitize_error_message(exc, raw_uri),
            )
            raise MongoDBConnectionError("MongoDB health ping failed.") from None

    def test_connection(self) -> bool:
        """Connect (if needed) and ping MongoDB, returning False on any connection error."""
        try:
            if not self.is_connected:
                self.connect()
            return self.ping()
        except MongoDBConnectionError as exc:
            logger.warning("MongoDB connection test failed: %s", exc)
            return False

    def close(self) -> None:
        """Close the active PyMongo client and reset connection handles."""
        if self._client is not None:
            self._safe_close_client(self._client)
            self._client = None
            self._database = None
            logger.info("MongoDB connection closed.")

    @staticmethod
    def _safe_close_client(client: MongoClient[dict[str, Any]] | None) -> None:
        """Close a PyMongo client safely if it was instantiated."""
        if client is not None:
            client.close()


# Shared manager instance; remains disconnected until `connect()` is explicitly called.
mongodb_manager: MongoDBManager = MongoDBManager()


def get_database() -> Database[dict[str, Any]]:
    """Return the active MongoDB database handle from the shared manager."""
    if not mongodb_manager.is_connected:
        raise MongoDBConnectionError(
            "MongoDB database is unavailable. Ensure the connection is initialized."
        )
    return mongodb_manager.database


def ensure_user_indexes(database: Database[dict[str, Any]] | None = None) -> str:
    """Ensure a unique ascending index exists on `users.email_normalized`."""
    target_db: Database[dict[str, Any]] = (
        database if database is not None else get_database()
    )
    raw_uri: str | None = (
        settings.mongodb_uri.get_secret_value() if settings.mongodb_uri else None
    )
    try:
        index_name: str = target_db[USERS_COLLECTION_NAME].create_index(
            [("email_normalized", ASCENDING)],
            unique=True,
            name=USER_EMAIL_INDEX_NAME,
        )
        logger.info(
            "Ensured unique index '%s' on collection '%s'.",
            index_name,
            USERS_COLLECTION_NAME,
        )
        return index_name
    except PyMongoError as exc:
        logger.error(
            "Failed to create user collection index: %s",
            _sanitize_error_message(exc, raw_uri),
        )
        raise MongoDBConnectionError(
            "Failed to ensure MongoDB user collection indexes."
        ) from None


def ensure_platform_indexes(database: Database[dict[str, Any]] | None = None) -> None:
    """Create non-vector operational indexes for logs, threats, incidents, and AI collections."""
    target_db: Database[dict[str, Any]] = (
        database if database is not None else get_database()
    )
    raw_uri: str | None = (
        settings.mongodb_uri.get_secret_value() if settings.mongodb_uri else None
    )
    try:
        target_db["security_logs"].create_index(
            [("timestamp", DESCENDING)], name="idx_logs_timestamp"
        )
        target_db["security_logs"].create_index(
            [("source_ip", ASCENDING), ("timestamp", DESCENDING)],
            name="idx_logs_source_ip_ts",
        )
        target_db["security_logs"].create_index(
            [("severity", ASCENDING), ("event_type", ASCENDING)],
            name="idx_logs_severity_event",
        )

        target_db["threat_events"].create_index(
            [("fingerprint", ASCENDING)],
            unique=True,
            name="uq_threats_fingerprint",
        )
        target_db["threat_events"].create_index(
            [("severity", ASCENDING), ("status", ASCENDING), ("detected_at", DESCENDING)],
            name="idx_threats_sev_status_ts",
        )

        target_db["incidents"].create_index(
            [("status", ASCENDING), ("priority", ASCENDING), ("created_at", DESCENDING)],
            name="idx_incidents_status_priority_ts",
        )
        target_db["knowledge_chunks"].create_index(
            [("document_id", ASCENDING), ("chunk_index", ASCENDING)],
            name="idx_kb_chunks_doc",
        )
        target_db["ai_conversations"].create_index(
            [("user_id", ASCENDING), ("updated_at", DESCENDING)],
            name="idx_conversations_user_ts",
        )
        target_db["investigations"].create_index(
            [("target_id", ASCENDING), ("created_at", DESCENDING)],
            name="idx_investigations_target_ts",
        )
        logger.info("Ensured platform MongoDB collection indexes.")
    except PyMongoError as exc:
        logger.error(
            "Failed to create platform collection indexes: %s",
            _sanitize_error_message(exc, raw_uri),
        )
        raise MongoDBConnectionError(
            "Failed to ensure MongoDB platform collection indexes."
        ) from None
