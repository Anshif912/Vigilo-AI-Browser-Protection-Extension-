import logging
import os
import threading
import time
from collections import OrderedDict, deque
from typing import Deque, Optional, Tuple

from fastapi import HTTPException, Request, status

logger = logging.getLogger("vigilo.ratelimit")

DEFAULT_RATE_LIMIT_REQUESTS = int(os.getenv("VIGILO_RATE_LIMIT_REQUESTS", "120"))
DEFAULT_RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("VIGILO_RATE_LIMIT_WINDOW_SECONDS", "60"))
MAX_TRACKED_CLIENTS = 4096


def _extract_client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for", "")
    if forwarded_for:
        first_ip = forwarded_for.split(",")[0].strip()
        if first_ip:
            return first_ip
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class SlidingWindowRateLimiter:
    """
    Thread-safe bounded sliding-window rate limiter.
    Uses optional Redis backend when REDIS_URL is configured and `redis` package is
    installed (recommended for multi-worker/multi-instance deployments), otherwise
    falls back to a bounded in-memory sliding window (suitable for single-worker
    deployments behind a reverse proxy).
    """

    def __init__(
        self,
        max_requests: int = DEFAULT_RATE_LIMIT_REQUESTS,
        window_seconds: int = DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
        max_clients: int = MAX_TRACKED_CLIENTS,
    ):
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self.max_clients = max(1, max_clients)
        self._lock = threading.Lock()
        self._buckets: "OrderedDict[str, Deque[float]]" = OrderedDict()
        self._redis_client = self._init_redis()

    def _init_redis(self):
        redis_url = os.getenv("REDIS_URL", "").strip()
        if not redis_url:
            return None
        try:
            import redis  # type: ignore

            client = redis.from_url(redis_url, socket_connect_timeout=1.0, socket_timeout=1.0)
            client.ping()
            logger.info("Rate limiter using shared Redis backend.")
            return client
        except Exception as exc:
            logger.warning("Redis rate-limiter unavailable (%s); falling back to bounded in-memory limiter.", exc)
            return None

    def check(self, key: str) -> Tuple[bool, int]:
        """Returns (allowed, retry_after_seconds)."""
        if self._redis_client is not None:
            try:
                now_bucket = int(time.time() // self.window_seconds)
                redis_key = f"vigilo:rl:{key}:{now_bucket}"
                count = self._redis_client.incr(redis_key)
                if count == 1:
                    self._redis_client.expire(redis_key, self.window_seconds + 1)
                if count > self.max_requests:
                    retry_after = max(1, self.window_seconds - (int(time.time()) % self.window_seconds))
                    return False, retry_after
                return True, 0
            except Exception as exc:
                logger.warning("Redis rate-limit check failed (%s); falling back to in-memory limiter.", exc)

        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self.max_clients:
                    self._buckets.popitem(last=False)
                bucket = deque()
                self._buckets[key] = bucket
            else:
                self._buckets.move_to_end(key)

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(bucket[0] + self.window_seconds - now) + 1)
                return False, retry_after

            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


analysis_rate_limiter = SlidingWindowRateLimiter()


def enforce_analysis_rate_limit(request: Request) -> None:
    enabled = os.getenv("VIGILO_RATE_LIMIT_ENABLED", "true").strip().lower()
    if enabled in ("0", "false", "no", "off"):
        return

    client_ip = _extract_client_ip(request)
    allowed, retry_after = analysis_rate_limiter.check(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please retry shortly.",
            headers={"Retry-After": str(retry_after)},
        )
