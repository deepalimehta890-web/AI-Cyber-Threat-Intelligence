"""API router package for HTTP endpoints."""

from app.api.agents import router as agents_router
from app.api.analytics import router as analytics_router
from app.api.assistant import router as assistant_router
from app.api.auth import router as auth_router
from app.api.incidents import router as incidents_router
from app.api.logs import router as logs_router
from app.api.rag import router as rag_router
from app.api.threats import router as threats_router
from app.api.users import router as users_router

__all__ = [
    "agents_router",
    "analytics_router",
    "assistant_router",
    "auth_router",
    "incidents_router",
    "logs_router",
    "rag_router",
    "threats_router",
    "users_router",
]
