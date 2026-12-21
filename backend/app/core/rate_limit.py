"""In-memory sliding-window rate limiting middleware with safe memory bounds."""

import time
from collections import defaultdict, deque
from threading import Lock
from typing import Callable

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

_MAX_TRACKED_KEYS = 4096


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Apply sliding-window per-client rate limiting across API endpoints."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        enabled: bool = True,
        max_requests: int = 180,
        window_seconds: int = 60,
        trust_proxy_headers: bool = False,
        exempt_paths: tuple[str, ...] = ("/", "/docs", "/redoc", "/openapi.json", "/api/v1/health"),
    ) -> None:
        super().__init__(app)
        self.enabled = enabled
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.trust_proxy_headers = trust_proxy_headers
        self.exempt_paths = exempt_paths
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def _client_key(self, request: Request) -> str:
        ip = request.client.host if request.client else "unknown"
        if self.trust_proxy_headers:
            forwarded = request.headers.get("x-forwarded-for")
            if forwarded:
                ip = forwarded.split(",")[0].strip() or ip
        return f"{ip}:{request.url.path}"

    def _prune_stale_buckets(self, cutoff: float) -> None:
        stale_keys = [
            key
            for key, bucket in self._buckets.items()
            if not bucket or bucket[-1] <= cutoff
        ]
        for key in stale_keys:
            self._buckets.pop(key, None)

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Response]
    ) -> Response:
        if not self.enabled or request.url.path in self.exempt_paths:
            return await call_next(request)

        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = self._client_key(request)

        with self._lock:
            if len(self._buckets) > _MAX_TRACKED_KEYS:
                self._prune_stale_buckets(cutoff)

            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])))
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={
                        "error": "rate_limit_exceeded",
                        "detail": "Rate limit exceeded. Retry shortly.",
                    },
                    headers={
                        "Retry-After": str(retry_after),
                        "X-RateLimit-Limit": str(self.max_requests),
                        "X-RateLimit-Remaining": "0",
                    },
                )

            bucket.append(now)
            remaining = max(0, self.max_requests - len(bucket))

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(self.max_requests)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response
