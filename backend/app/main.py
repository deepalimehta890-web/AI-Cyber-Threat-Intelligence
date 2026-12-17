"""FastAPI application entry point for the AI Cyber Threat & Data Intelligence Platform."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI

from app.api.auth import router as auth_router
from app.api.users import router as users_router
from app.database.mongodb import (
    MongoDBConnectionError,
    ensure_user_indexes,
    mongodb_manager,
)

logger: logging.Logger = logging.getLogger(__name__)

APP_TITLE: str = "AI Cyber Threat & Data Intelligence Platform"
APP_DESCRIPTION: str = (
    "AI-powered defensive cybersecurity and data intelligence platform."
)
APP_VERSION: str = "0.1.0"


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Manage MongoDB startup connection, index creation, and clean shutdown."""
    try:
        database = mongodb_manager.connect()
        ensure_user_indexes(database)
    except MongoDBConnectionError as exc:
        logger.error("Application startup aborted due to MongoDB error: %s", exc)
        mongodb_manager.close()
        raise

    try:
        yield
    finally:
        mongodb_manager.close()


# Initialize the FastAPI application instance with lifespan and OpenAPI metadata.
app: FastAPI = FastAPI(
    title=APP_TITLE,
    description=APP_DESCRIPTION,
    version=APP_VERSION,
    lifespan=lifespan,
)

app.include_router(auth_router)
app.include_router(users_router)


@app.get("/")
def home() -> dict[str, str]:
    """Return basic service metadata for the root homepage endpoint."""
    return {
        "message": APP_TITLE,
        "status": "Backend is running",
        "version": APP_VERSION,
    }


@app.get("/health")
def health_check() -> dict[str, str]:
    """Return service health status for readiness and liveness checks."""
    return {
        "status": "healthy",
        "service": "FastAPI Backend",
    }
