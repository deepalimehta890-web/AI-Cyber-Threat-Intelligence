"""MongoDB repository for persisting and querying user accounts."""

from datetime import datetime, timezone
import logging
from typing import Any

from bson import ObjectId
from pymongo import ReturnDocument
from pymongo.collection import Collection
from pymongo.database import Database
from pymongo.errors import DuplicateKeyError, PyMongoError

from app.core.security import hash_password
from app.database.mongodb import USERS_COLLECTION_NAME, get_database
from app.schemas.user import (
    DEFAULT_PUBLIC_ROLE,
    UserRegisterRequest,
    UserResponse,
    UserRole,
    normalize_email,
)

logger: logging.Logger = logging.getLogger(__name__)


class UserRepositoryError(RuntimeError):
    """Base exception for user repository persistence failures."""


class DuplicateEmailError(UserRepositoryError):
    """Raised when attempting to create a user with an already-registered email."""


class UserRepository:
    """Data-access layer for the MongoDB `users` collection."""

    def __init__(self, database: Database[dict[str, Any]] | None = None) -> None:
        """Initialize the repository with an optional injected database handle."""
        self._database: Database[dict[str, Any]] | None = database

    @property
    def _collection(self) -> Collection[dict[str, Any]]:
        """Resolve the `users` collection from the injected or active database."""
        target_db: Database[dict[str, Any]] = (
            self._database if self._database is not None else get_database()
        )
        return target_db[USERS_COLLECTION_NAME]

    @staticmethod
    def _parse_object_id(user_id: str) -> ObjectId | None:
        """Convert a string user ID to ObjectId, returning None if invalid."""
        if not isinstance(user_id, str):
            return None
        cleaned: str = user_id.strip()
        if not cleaned or not ObjectId.is_valid(cleaned):
            return None
        return ObjectId(cleaned)

    @staticmethod
    def _to_user_response(document: dict[str, Any]) -> UserResponse:
        """Map a MongoDB user document to a password-free UserResponse."""
        return UserResponse.model_validate(
            {
                "id": str(document["_id"]),
                "name": document["name"],
                "email": document["email"],
                "role": document["role"],
                "is_active": document.get("is_active", True),
                "created_at": document["created_at"],
            }
        )

    def create_user(self, user_data: UserRegisterRequest) -> UserResponse:
        """Hash the user's password and insert a new viewer account into MongoDB."""
        normalized: str = str(normalize_email(str(user_data.email)))
        password_hash: str = hash_password(user_data.password)
        created_at: datetime = datetime.now(timezone.utc)

        # Public registration always assigns the least-privileged viewer role.
        document: dict[str, Any] = {
            "name": user_data.name,
            "email": normalized,
            "email_normalized": normalized,
            "hashed_password": password_hash,
            "role": DEFAULT_PUBLIC_ROLE.value,
            "is_active": True,
            "created_at": created_at,
        }

        try:
            result = self._collection.insert_one(document)
        except DuplicateKeyError:
            raise DuplicateEmailError(
                "A user with this email address already exists."
            ) from None
        except PyMongoError:
            logger.error("Database error while creating user account.")
            raise UserRepositoryError("Failed to create user account.") from None

        created_document: dict[str, Any] = {
            **document,
            "_id": result.inserted_id,
        }
        return self._to_user_response(created_document)

    def get_by_email(self, email: str) -> UserResponse | None:
        """Retrieve a public user response by normalized email address."""
        document: dict[str, Any] | None = self.get_auth_record_by_email(email)
        if document is None:
            return None
        return self._to_user_response(document)

    def list_users(self, *, limit: int = 100) -> list[UserResponse]:
        """List registered user accounts without password hashes (Admin use)."""
        try:
            cursor = self._collection.find({}).limit(limit)
            return [self._to_user_response(doc) for doc in cursor]
        except PyMongoError:
            logger.error("Database error while listing users.")
            raise UserRepositoryError("Failed to list users.") from None

    def get_auth_record_by_email(self, email: str) -> dict[str, Any] | None:
        """Retrieve raw user record (including hashed_password) for internal auth only."""
        if not isinstance(email, str):
            return None
        normalized: str = str(normalize_email(email))
        if not normalized:
            return None

        try:
            return self._collection.find_one({"email_normalized": normalized})
        except PyMongoError:
            logger.error("Database error while querying user by email.")
            raise UserRepositoryError("Failed to retrieve user.") from None

    def get_by_id(self, user_id: str) -> UserResponse | None:
        """Retrieve a public user response by MongoDB ObjectId string."""
        object_id: ObjectId | None = self._parse_object_id(user_id)
        if object_id is None:
            return None

        try:
            document: dict[str, Any] | None = self._collection.find_one(
                {"_id": object_id}
            )
        except PyMongoError:
            logger.error("Database error while querying user by ID.")
            raise UserRepositoryError("Failed to retrieve user.") from None

        if document is None:
            return None
        return self._to_user_response(document)

    def list_users(self, *, limit: int = 100) -> list[UserResponse]:
        """List registered user accounts without password hashes (Admin use)."""
        try:
            cursor = self._collection.find({}).limit(limit)
            return [self._to_user_response(doc) for doc in cursor]
        except PyMongoError:
            logger.error("Database error while listing users.")
            raise UserRepositoryError("Failed to list users.") from None

    def update_role(
        self, user_id: str, role: UserRole | str
    ) -> UserResponse | None:
        """Validate and update a user's authorization role."""
        validated_role: UserRole = UserRole(role)
        object_id: ObjectId | None = self._parse_object_id(user_id)
        if object_id is None:
            return None

        try:
            updated_doc: dict[str, Any] | None = self._collection.find_one_and_update(
                {"_id": object_id},
                {"$set": {"role": validated_role.value}},
                return_document=ReturnDocument.AFTER,
            )
        except PyMongoError:
            logger.error("Database error while updating user role.")
            raise UserRepositoryError("Failed to update user role.") from None

        if updated_doc is None:
            return None
        return self._to_user_response(updated_doc)

    def set_active_status(
        self, user_id: str, is_active: bool
    ) -> UserResponse | None:
        """Activate or deactivate a user account and return the updated user."""
        if not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")
        object_id: ObjectId | None = self._parse_object_id(user_id)
        if object_id is None:
            return None

        try:
            updated_doc: dict[str, Any] | None = self._collection.find_one_and_update(
                {"_id": object_id},
                {"$set": {"is_active": is_active}},
                return_document=ReturnDocument.AFTER,
            )
        except PyMongoError:
            logger.error("Database error while updating user active status.")
            raise UserRepositoryError("Failed to update user status.") from None

        if updated_doc is None:
            return None
        return self._to_user_response(updated_doc)
