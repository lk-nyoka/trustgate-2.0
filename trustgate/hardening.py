"""Production middleware: per-client rate limiting, security headers, structured request logs."""
import ipaddress
import json
import logging
import threading
import time
import uuid
from collections import defaultdict, deque

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

log = logging.getLogger("trustgate.http")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    # Inline plus same-origin assets only; nothing is loaded from third parties.
    "Content-Security-Policy": ("default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                                "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
}


class RateLimiter:
    """Sliding window, in memory (per process). Fine for one instance; use Redis if you scale out."""

    def __init__(self, limit, window_s=60, clock=time.monotonic):
        self.limit, self.window, self.clock = limit, window_s, clock
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()
        self._last_prune = clock()

    def _prune(self, now):
        """Forget clients whose newest request is older than the window, so one-off visitors cannot pile up."""
        for k in [k for k, q in self._hits.items() if not q or now - q[-1] > self.window]:
            del self._hits[k]
        self._last_prune = now

    def allow(self, key):
        now = self.clock()
        with self._lock:
            if len(self._hits) > 1000 or now - self._last_prune > self.window:
                self._prune(now)
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False, max(1, int(self.window - (now - q[0])))
            q.append(now)
            return True, 0


def client_ip(headers, peer, trusted_hops=0):
    """Best-effort client address for rate limiting.

    Never trusts a client-supplied X-Forwarded-For: with trusted_hops == 0 (default) only the socket
    peer is used. With N trusted proxies in front, each appends the address it saw, so the real client
    is the Nth entry FROM THE RIGHT; anything an attacker injects sits to the left and is ignored.
    Malformed values, or a header shorter than the trusted hop count, fall back to the socket peer."""
    peer = peer or "anon"
    if trusted_hops < 1:
        return peer
    entries = [e.strip() for e in (headers.get("x-forwarded-for") or "").split(",") if e.strip()]
    if len(entries) < trusted_hops:
        return peer
    candidate = entries[-trusted_hops]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return peer


DEFAULT_PROXY_HOPS_PRODUCTION = 1   # Render's edge appends one entry; verify with /admin/whoami


class Hardening(BaseHTTPMiddleware):
    def __init__(self, app, api_limit=120, login_limit=10, trust_proxy=False, hsts=False, trusted_hops=None):
        super().__init__(app)
        self.api = RateLimiter(api_limit)
        self.login = RateLimiter(login_limit)  # brute-force guard for the password form
        self.trust_proxy, self.hsts = trust_proxy, hsts
        # one rule for every limiter: the Nth entry from the right of X-Forwarded-For, never the left-most (client-supplied)
        self.hops = trusted_hops if trusted_hops is not None else (1 if trust_proxy else 0)

    async def dispatch(self, request, call_next):
        rid = uuid.uuid4().hex[:12]
        ip = client_ip(request.headers, request.client.host if request.client else None, self.hops)
        path = request.url.path
        started = time.perf_counter()
        limiter = self.login if (path == "/login" and request.method == "POST") else self.api
        if path != "/healthz":
            ok, retry = limiter.allow(ip)
            if not ok:
                resp = JSONResponse({"detail": "rate limit exceeded"}, status_code=429,
                                    headers={"Retry-After": str(retry)})
                self._finish(resp, rid)
                self._log(request, ip, rid, 429, started)
                return resp
        resp = await call_next(request)
        self._finish(resp, rid)
        self._log(request, ip, rid, resp.status_code, started)
        return resp

    def _finish(self, resp, rid):
        for k, v in SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
        if self.hsts:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        resp.headers["X-Request-Id"] = rid

    def _log(self, request, ip, rid, status, started):
        # Never log headers, cookies, bodies or query strings: they carry credentials.
        log.info(json.dumps({"rid": rid, "ip": ip, "method": request.method, "path": request.url.path,
                             "status": status, "ms": round((time.perf_counter() - started) * 1000, 1)}))
