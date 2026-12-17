"""Security log ingestion API endpoints."""

import logging
from datetime import datetime
import math
from typing import Annotated, Any

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Query,
    UploadFile,
    status,
)
from fastapi.responses import JSONResponse
from pymongo.database import Database

from app.core.dependencies import require_analyst, require_authenticated_user
from app.database.log_repository import (
    LogStorageConnectionError,
    LogStorageError,
    LogStorageInsertError,
    SecurityLogRepository,
)
from app.database.mongodb import MongoDBConnectionError, get_database
from app.ingestion.parser import LogFormat
from app.ingestion.validation import (
    EmptyUploadError,
    FileSizeLimitExceededError,
    LogIngestionValidator,
    MalformedLogFileError,
    RecordLimitExceededError,
    UnsupportedIngestionFormatError,
)
from app.schemas.ingestion import LogListResponse, LogUploadResponse, LogUploadStatus
from app.schemas.user import UserResponse
from app.services.log_ingestion_service import LogIngestionService

logger: logging.Logger = logging.getLogger(__name__)

_READ_CHUNK_SIZE_BYTES: int = 1024 * 1024  # 1 MB

router: APIRouter = APIRouter(
    prefix="/api/v1/logs",
    tags=["Logs"],
)


def get_log_database() -> Database[dict[str, Any]]:
    """Resolve the active MongoDB database or raise a safe HTTP 503 if unavailable."""
    try:
        return get_database()
    except MongoDBConnectionError:
        logger.error("Log upload aborted: MongoDB database is unavailable.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Log storage service is temporarily unavailable.",
        ) from None


def get_log_repository(
    database: Annotated[Database[dict[str, Any]], Depends(get_log_database)],
) -> SecurityLogRepository:
    """Provide a SecurityLogRepository bound to the active MongoDB database."""
    return SecurityLogRepository(database=database)


def get_log_ingestion_validator() -> LogIngestionValidator:
    """Provide a reusable LogIngestionValidator with configured upload limits."""
    return LogIngestionValidator()


def get_log_ingestion_service(
    validator: Annotated[
        LogIngestionValidator, Depends(get_log_ingestion_validator)
    ],
    repository: Annotated[SecurityLogRepository, Depends(get_log_repository)],
) -> LogIngestionService:
    """Provide the integrated LogIngestionService for upload requests."""
    return LogIngestionService(validator=validator, repository=repository)


async def _read_upload_bounded(file: UploadFile, max_bytes: int) -> bytes:
    """Read an uploaded file in bounded chunks to prevent oversized memory buffering."""
    chunks: list[bytes] = []
    total_bytes: int = 0

    while True:
        chunk: bytes = await file.read(_READ_CHUNK_SIZE_BYTES)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > max_bytes:
            raise FileSizeLimitExceededError(
                f"Uploaded file size exceeds maximum allowed limit ({max_bytes} bytes)."
            )
        chunks.append(chunk)

    return b"".join(chunks)


@router.post(
    "/upload",
    response_model=LogUploadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and ingest CSV or JSON security logs",
    responses={
        status.HTTP_207_MULTI_STATUS: {
            "model": LogUploadResponse,
            "description": "Partially valid batch: valid logs stored and invalid records reported.",
        },
        status.HTTP_400_BAD_REQUEST: {
            "description": "Empty upload or malformed CSV/JSON content.",
        },
        status.HTTP_413_CONTENT_TOO_LARGE: {
            "description": "Uploaded file exceeds maximum allowed size.",
        },
        status.HTTP_415_UNSUPPORTED_MEDIA_TYPE: {
            "description": "Unsupported file format or extension mismatch.",
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "model": LogUploadResponse,
            "description": "Record limit exceeded or all records failed schema validation.",
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "description": "MongoDB storage service is unavailable.",
        },
    },
)
async def upload_security_logs(
    _current_user: Annotated[UserResponse, Depends(require_analyst)],
    ingestion_service: Annotated[
        LogIngestionService, Depends(get_log_ingestion_service)
    ],
    file: UploadFile = File(..., description="CSV or JSON security log file."),
    file_format: LogFormat | None = Query(
        default=None,
        description="Optional format ('csv' or 'json'); verified against filename and content.",
    ),
) -> JSONResponse:
    """Validate, parse, normalize, and store an uploaded CSV or JSON security log file."""
    # Do not trust client-supplied Content-Type alone; resolve format via query/filename and strict parsing.
    try:
        LogIngestionValidator.resolve_format(
            file_format=file_format,
            filename=file.filename,
        )
        raw_content: bytes = await _read_upload_bounded(
            file, ingestion_service.max_file_size_bytes
        )
        result: LogUploadResponse = ingestion_service.ingest_upload(
            raw_content,
            file_format=file_format,
            filename=file.filename,
        )
    except UnsupportedIngestionFormatError as exc:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=str(exc),
        ) from None
    except FileSizeLimitExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from None
    except (EmptyUploadError, MalformedLogFileError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from None
    except RecordLimitExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None
    except (LogStorageConnectionError, MongoDBConnectionError):
        logger.error("Log upload aborted: MongoDB database is unavailable.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Log storage service is temporarily unavailable.",
        ) from None
    except LogStorageInsertError:
        logger.error("Log upload failed during MongoDB insertion.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to store security logs.",
        ) from None
    except Exception:
        logger.error("Unexpected error during security log upload.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to process security log upload.",
        ) from None
    finally:
        await file.close()

    if result.status == LogUploadStatus.STORED:
        response_status = status.HTTP_201_CREATED
    elif result.status == LogUploadStatus.PARTIAL:
        response_status = status.HTTP_207_MULTI_STATUS
    else:
        response_status = status.HTTP_422_UNPROCESSABLE_CONTENT

    return JSONResponse(
        status_code=response_status,
        content=result.model_dump(mode="json"),
    )


@router.get(
    "",
    response_model=LogListResponse,
    status_code=status.HTTP_200_OK,
    summary="List and filter stored security logs",
)
def list_security_logs(
    _current_user: Annotated[UserResponse, Depends(require_authenticated_user)],
    repository: Annotated[SecurityLogRepository, Depends(get_log_repository)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    severity: str | None = Query(default=None),
    source: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
) -> LogListResponse:
    """Return paginated and filtered security logs from MongoDB."""
    try:
        items, total = repository.list_logs(
            page=page,
            page_size=page_size,
            severity=severity,
            source=source,
            event_type=event_type,
            source_ip=source_ip,
            search=search,
            start_time=start_time,
            end_time=end_time,
        )
    except LogStorageConnectionError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Log storage service is temporarily unavailable.",
        ) from None
    except LogStorageError:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve security logs.",
        ) from None

    total_pages = math.ceil(total / page_size) if total > 0 else 0
    return LogListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )
