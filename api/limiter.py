import time
import threading
from collections import defaultdict
from functools import wraps
from flask import request, jsonify
import logging

logger = logging.getLogger("secure_api.limiter")


class InMemoryRateLimiter:
    """
    Thread-safe in-memory sliding window rate limiter.
    Keyed by real client IP (request.remote_addr).
    """
    def __init__(self):
        self._lock = threading.Lock()
        # storage: { key: [timestamp, timestamp, ...] }
        self._storage = defaultdict(list)

    def is_allowed(self, key: str, max_requests: int, window_seconds: int) -> bool:
        now = time.time()
        with self._lock:
            timestamps = self._storage[key]
            # Prune timestamps older than window
            cutoff = now - window_seconds
            self._storage[key] = [t for t in timestamps if t > cutoff]

            if len(self._storage[key]) >= max_requests:
                return False

            self._storage[key].append(now)
            return True


# Global rate limiter instance
rate_limiter = InMemoryRateLimiter()


def rate_limit(max_requests: int, window_seconds: int = 60, scope: str = "general"):
    """
    Decorator to enforce rate limiting on specific endpoints.
    Returns 429 Too Many Requests if rate limit is exceeded.
    """
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            client_ip = request.remote_addr or "127.0.0.1"
            key = f"{scope}:{client_ip}"

            if not rate_limiter.is_allowed(key, max_requests, window_seconds):
                logger.warning(
                    "Rate limit exceeded: IP %s hit limit for '%s' (%d req / %ds)",
                    client_ip,
                    scope,
                    max_requests,
                    window_seconds
                )
                response = jsonify({
                    "error": "Too Many Requests",
                    "message": f"Terlalu banyak permintaan. Batas maksimal {max_requests} permintaan per {window_seconds} detik."
                })
                response.status_code = 429
                response.headers["Retry-After"] = str(window_seconds)
                return response

            return f(*args, **kwargs)
        return decorated
    return decorator
