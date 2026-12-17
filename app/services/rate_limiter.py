"""Thread-safe sliding-window rate limiter for API routes."""

from __future__ import annotations

from collections import deque
from functools import wraps
import hashlib
import math
import threading
import time
from typing import Deque, Dict, Tuple

from flask import current_app, g, jsonify, request


class SlidingWindowRateLimiter:
    """In-memory sliding-window rate limiter keyed by client IP or API key."""

    def __init__(self) -> None:
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def check(
        self, key: str, *, limit: int, window_seconds: int = 60
    ) -> Tuple[bool, int, int]:
        """Record a request if under limit; return (allowed, remaining, retry_after_sec)."""
        if limit <= 0:
            raise ValueError("limit must be greater than zero")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than zero")

        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(1, math.ceil((bucket[0] + window_seconds) - now))
                return False, 0, retry_after

            bucket.append(now)
            remaining = max(0, limit - len(bucket))

            # Evict stale idle keys periodically so memory remains bounded.
            if len(self._hits) > 256:
                stale = [k for k, q in self._hits.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    self._hits.pop(k, None)

            return True, remaining, 0


def _client_rate_key() -> str:
    api_key = (request.headers.get("X-API-Key") or request.args.get("api_key") or "").strip()
    if api_key:
        digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:16]
        return f"key:{digest}"
    forwarded_for = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
    client_ip = forwarded_for or request.remote_addr or "local"
    return f"ip:{client_ip}"


def rate_limit(fn):
    """Apply per-app sliding-window rate limiting to a Flask API endpoint."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_app.config.get("RATE_LIMIT_ENABLED", True):
            return fn(*args, **kwargs)

        limiter = current_app.extensions.setdefault(
            "api_rate_limiter", SlidingWindowRateLimiter()
        )
        limit = int(current_app.config.get("API_RATE_LIMIT_PER_MIN", 60))
        window = int(current_app.config.get("API_RATE_LIMIT_WINDOW_SECONDS", 60))

        allowed, remaining, retry_after = limiter.check(
            _client_rate_key(), limit=limit, window_seconds=window
        )
        g._rate_limit_headers = {
            "X-RateLimit-Limit": str(limit),
            "X-RateLimit-Remaining": str(remaining),
        }

        if not allowed:
            resp = jsonify(
                {
                    "status": "error",
                    "error": "Rate limit exceeded. Try again later.",
                    "retry_after": retry_after,
                }
            )
            resp.status_code = 429
            resp.headers["X-RateLimit-Limit"] = str(limit)
            resp.headers["X-RateLimit-Remaining"] = "0"
            resp.headers["Retry-After"] = str(retry_after)
            return resp

        response = current_app.make_response(fn(*args, **kwargs))
        for header_name, header_val in g._rate_limit_headers.items():
            response.headers[header_name] = header_val
        return response

    return wrapper
