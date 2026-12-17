"""FastAPI application entry point for the AI Cyber Threat & Data Intelligence Platform."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import (
    agents_router,
    analytics_router,
    assistant_router,
    auth_router,
    incidents_router,
    logs_router,
    rag_router,
    threats_router,
    users_router,
)
from app.core.config import settings
from app.core.rate_limit import SecurityAndRateLimitMiddleware
from app.database.mongodb import (
    MongoDBConnectionError,
    ensure_platform_indexes,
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
        ensure_platform_indexes(database)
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

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.get_cors_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)
app.add_middleware(SecurityAndRateLimitMiddleware)

app.include_router(auth_router)
app.include_router(users_router)
app.include_router(logs_router)
app.include_router(threats_router)
app.include_router(analytics_router)
app.include_router(assistant_router)
app.include_router(rag_router)
app.include_router(agents_router)
app.include_router(incidents_router)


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


@app.get("/health/ready")
def readiness_check() -> dict[str, Any]:
    """Check MongoDB readiness without exposing credentials."""
    db_ok = False
    if mongodb_manager.is_connected:
        try:
            db_ok = mongodb_manager.ping()
        except MongoDBConnectionError:
            db_ok = False
    return {
        "status": "ready" if db_ok else "degraded",
        "mongodb_connected": db_ok,
        "environment": settings.environment,
    }
