"""Incident management package."""

from app.incidents.repository import (
    INCIDENTS_COLLECTION_NAME,
    IncidentRepository,
    IncidentRepositoryError,
)

__all__ = [
    "INCIDENTS_COLLECTION_NAME",
    "IncidentRepository",
    "IncidentRepositoryError",
]
