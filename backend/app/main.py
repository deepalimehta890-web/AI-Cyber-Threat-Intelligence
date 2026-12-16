"""FastAPI application entry point for the AI Cyber Threat & Data Intelligence Platform."""

from fastapi import FastAPI

APP_TITLE: str = "AI Cyber Threat & Data Intelligence Platform"
APP_DESCRIPTION: str = (
    "AI-powered defensive cybersecurity and data intelligence platform."
)
APP_VERSION: str = "0.1.0"

# Initialize the FastAPI application instance with core metadata for OpenAPI docs.
app: FastAPI = FastAPI(
    title=APP_TITLE,
    description=APP_DESCRIPTION,
    version=APP_VERSION,
)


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
