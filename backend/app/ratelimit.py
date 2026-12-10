"""In-memory sliding-window rate limiting (per process)."""
import time
from collections import defaultdict, deque
from threading import Lock
from fastapi import HTTPException, Request
from app.config import settings

_LOCK = Lock()
_BUCKETS: dict[str, deque] = defaultdict(deque)


def client_ip(request: Request) -> str:
    """Real client IP. X-Forwarded-For is client-controlled on its left side, so take the
    entry added by our own trusted proxy (counted from the right), never the first one."""
    hops = settings.trusted_proxy_count
    xff = request.headers.get("x-forwarded-for", "")
    if hops > 0 and xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        if len(parts) >= hops:
            return parts[-hops][:45]
    return ((request.client.host if request.client else "") or "unknown")[:45]


def enforce(key: str, limit: int, window_sec: int, message: str = "Too many requests. Please wait and try again.") -> None:
    now = time.monotonic()
    with _LOCK:
        bucket = _BUCKETS[key]
        while bucket and now - bucket[0] > window_sec:
            bucket.popleft()
        if len(bucket) >= limit:
            raise HTTPException(429, message)
        bucket.append(now)
        if len(_BUCKETS) > 20000:  # bound memory
            for k in [k for k, v in _BUCKETS.items() if not v][:5000]:
                _BUCKETS.pop(k, None)


def enforce_rate_limit(ip: str, limit: int | None = None, window_sec: int = 60) -> None:
    enforce(f"ip:{ip}", limit or settings.rate_limit_per_minute, window_sec,
            "Too many requests. Please wait a minute and try again.")
