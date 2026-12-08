import importlib
import sys

import pytest
from fastapi.testclient import TestClient

from tests.conftest import Env
from trustgate.api import create_app
from trustgate.service import AuditLog, TrustService


def client(env, **hard):
    app = create_app(env.svc, {"demo": ("user_1", "pw")}, csrf_secret="s", hardening=hard or {})
    return TestClient(app)


def test_security_headers_and_request_id(tmp_path):
    r = client(Env()).get("/healthz")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert "connect-src 'self'" in r.headers["content-security-policy"]  # the /try page fetches its own API
    assert r.headers["x-request-id"]


def test_login_is_rate_limited():
    c = client(Env(), login_limit=3)
    codes = [c.post("/login", data={"username": "demo", "password": "bad"}, follow_redirects=False).status_code
             for _ in range(5)]
    assert codes[-1] == 429 and 429 not in codes[:3]
    assert c.post("/login", data={"username": "x", "password": "y"}).headers["retry-after"]


def test_api_rate_limit_and_healthz_exempt():
    c = client(Env(), api_limit=2)
    statuses = [c.get("/v1/intents/x").status_code for _ in range(4)]
    assert statuses[-1] == 429
    assert all(c.get("/healthz").status_code == 200 for _ in range(10))


def test_forwarded_for_only_trusted_behind_proxy():
    c = client(Env(), api_limit=1, trust_proxy=False)
    c.get("/v1/intents/x", headers={"x-forwarded-for": "1.1.1.1"})
    assert c.get("/v1/intents/x", headers={"x-forwarded-for": "2.2.2.2"}).status_code == 429  # header ignored
    c = client(Env(), api_limit=1, trust_proxy=True)
    c.get("/v1/intents/x", headers={"x-forwarded-for": "1.1.1.1"})
    assert c.get("/v1/intents/x", headers={"x-forwarded-for": "2.2.2.2"}).status_code != 429


def test_readyz_reports_chain():
    assert client(Env()).get("/readyz").json() == {"ok": True, "audit_chain_valid": True}


def test_audit_survives_restart_and_detects_tampering(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    env = Env()
    env.svc.audit = AuditLog(env.clock, path)
    env.propose("cpt-jnb-economy-180")
    n = len(env.svc.audit.events)
    assert n >= 3
    reloaded = AuditLog(env.clock, path)
    assert len(reloaded.events) == n and reloaded.verify()
    reloaded.append(None, "X", {})  # chain continues after reload
    assert reloaded.verify() and AuditLog(env.clock, path).verify()
    text = open(path).read().replace("economy", "ECONOMY", 1).replace("180", "999", 1)
    open(path, "w").write(text)
    with pytest.raises(RuntimeError):
        AuditLog(env.clock, path)


def test_production_refuses_missing_or_weak_secrets(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    for k in ("AGENT_API_KEY", "DEMO_PASSWORD", "ADMIN_KEY", "CSRF_SECRET"):
        monkeypatch.delenv(k, raising=False)
    def load():  # demo_app builds the app at import time
        sys.modules.pop("trustgate.demo_app", None)
        return importlib.import_module("trustgate.demo_app")

    with pytest.raises(RuntimeError, match="requires"):
        load()
    for k, v in dict(AGENT_API_KEY="a" * 30, DEMO_PASSWORD="short", ADMIN_KEY="k", CSRF_SECRET="c").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(RuntimeError, match="12 chars"):
        load()
    monkeypatch.setenv("DEMO_PASSWORD", "a-long-enough-password")
    app = load().app  # valid secrets: starts, with secure cookies and headers on
    assert TestClient(app).get("/healthz").headers["strict-transport-security"]
    sys.modules.pop("trustgate.demo_app", None)


def test_every_reason_code_has_plain_english():
    import re
    from trustgate.texts import REASON_TEXT
    src = "".join(open(f"trustgate/{n}.py", encoding="utf-8").read() for n in ("policy", "service", "scanner"))
    codes = set(re.findall(r'"((?:EXCEEDS|UNKNOWN|NOT|MERCHANT|CATEGORY|CURRENCY|POLICY|PAYEE|SOURCE|INVALID|TRUSTED|AMOUNT|WITHIN)_[A-Z_]+)"', src))
    codes -= {"NOT_APPLICABLE", "NOT_REQUIRED", "UNKNOWN_INTENT", "PAYEE_DIFFERS_FROM_PAGE", "POLICY_CONFIRMED", "POLICY_REVOKED", "POLICY_REPLACED", "POLICY_DRAFTED", "POLICY_ACTIVATED_FROM_DRAFT", "POLICY_RESUMED"}  # last ones: scanner flag (shown as CONTEXT_*) and event names
    assert codes - set(REASON_TEXT) == set(), codes - set(REASON_TEXT)


def test_spoofed_leftmost_forwarded_for_cannot_dodge_the_limit_behind_a_proxy():
    """One trusted hop: the proxy appends the real peer on the RIGHT. An attacker's own left-hand entries are ignored."""
    c = client(Env(), api_limit=1, trust_proxy=True)
    assert c.get("/v1/intents/x", headers={"x-forwarded-for": "6.6.6.6, 9.9.9.9"}).status_code != 429
    assert c.get("/v1/intents/x", headers={"x-forwarded-for": "7.7.7.7, 9.9.9.9"}).status_code == 429   # same real client
    assert c.get("/v1/intents/x", headers={"x-forwarded-for": "7.7.7.7, 8.8.8.8"}).status_code != 429   # a different real client


def test_rate_limiter_forgets_idle_clients():
    from trustgate.hardening import RateLimiter
    from trustgate.workspaces import _SlidingWindow
    t = [0.0]
    rl = RateLimiter(5, window_s=60, clock=lambda: t[0])
    for i in range(1500):
        rl.allow(f"client-{i}")
    t[0] = 61
    rl.allow("fresh")
    assert len(rl._hits) <= 2, len(rl._hits)
    sw = _SlidingWindow(5, 60, lambda: t[0])
    t[0] = 0
    for i in range(1500):
        sw.allow(f"c{i}")
    t[0] = 61
    sw.allow("fresh")
    assert len(sw._hits) <= 2, len(sw._hits)


def test_whoami_and_payment_resolution_are_admin_only_and_healthz_names_the_commit(monkeypatch):
    monkeypatch.setenv("GIT_COMMIT", "abcdef1234567890")
    app = create_app(Env().svc, {"demo": ("user_1", "pw")}, csrf_secret="s", admin_key="k" * 24)
    c = TestClient(app)
    assert c.get("/healthz").json()["commit"] == "abcdef123456"
    assert c.get("/admin/whoami").status_code == 403
    assert c.get("/admin/whoami", headers={"x-admin-key": "k" * 24}).json()["resolved_client"]
    assert c.post("/admin/payments/x/resolve", json={}).status_code == 403
    assert c.post("/admin/payments/nope/resolve", json={"outcome": "FAILED", "evidence": "long enough evidence"},
                  headers={"x-admin-key": "k" * 24}).status_code == 404
