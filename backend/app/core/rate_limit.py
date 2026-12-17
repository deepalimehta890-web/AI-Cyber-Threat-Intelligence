"""In-memory sliding-window rate limiter and HTTP security headers middleware."""

from collections import defaultdict, deque
import threading
import time

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from app.core.config import get_settings


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-client sliding-window request rate limiter."""

    def __init__(self, window_seconds: int = 60) -> None:
        self._window_seconds: int = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock: threading.Lock = threading.Lock()

    def clear(self) -> None:
        """Reset all tracked request timestamps (useful in tests)."""
        with self._lock:
            self._buckets.clear()

    def check(self, key: str, limit: int) -> tuple[bool, int]:
        """Record a request for `key` if under `limit`; return (allowed, retry_after_sec)."""
        now: float = time.monotonic()
        cutoff: float = now - self._window_seconds

        with self._lock:
            bucket: deque[float] = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after: int = max(1, int(self._window_seconds - (now - bucket[0])) + 1)
                return False, retry_after

            bucket.append(now)
            return True, 0


rate_limiter: SlidingWindowRateLimiter = SlidingWindowRateLimiter(window_seconds=60)


def _extract_client_id(request: Request) -> str:
    """Derive a stable client identifier for rate limiting without trusting spoofed headers blindly."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class SecurityAndRateLimitMiddleware(BaseHTTPMiddleware):
    """Applies baseline HTTP security headers and configurable API rate limiting."""

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        settings = get_settings()
        path: str = request.url.path

        # Skip rate limiting for health/root probes and non-API static/docs paths.
        if settings.rate_limit_enabled and path.startswith("/api/"):
            is_auth_path: bool = path.startswith("/api/v1/auth/login") or path.startswith(
                "/api/v1/auth/register"
            )
            limit: int = (
                settings.auth_rate_limit_requests_per_minute
                if is_auth_path
                else settings.rate_limit_requests_per_minute
            )
            client_key: str = f"{_extract_client_id(request)}:{'auth' if is_auth_path else 'api'}"
            allowed, retry_after = rate_limiter.check(client_key, limit)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Please try again shortly."},
                    headers={"Retry-After": str(retry_after)},
                )

        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
