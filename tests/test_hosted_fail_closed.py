"""The hosted review demo is task-bound: an expired or missing task mandate holds the next purchase and says why."""
import re
from datetime import timedelta

from fastapi.testclient import TestClient

from trustgate.workspaces import DEMO_MANDATE_MINUTES, make_review_workspace_factory

ECON, FLEX, AIR = "cpt-jnb-economy-180", "cpt-jnb-flex-320", "merchant_demo_airlines"


def fresh():
    svc, key, _, user = make_review_workspace_factory()()
    return svc, key, user


def test_hosted_workspace_is_fail_closed_with_a_seeded_economy_mandate():
    svc, key, user = fresh()
    assert svc.require_mandate is True
    states = {r["facts"].product_id: r["state"] for r in svc._intents.values()}
    assert states[ECON] == "CAPTURED"                  # in the task, so it passed
    assert states[FLEX] == "HELD_FOR_APPROVAL"


def test_after_expiry_the_next_purchase_is_held_and_the_reason_is_plain():
    svc, key, user = fresh()
    base = svc.clock()
    svc.clock = lambda: base + timedelta(minutes=DEMO_MANDATE_MINUTES)       # exactly at expiry
    d = svc.propose_purchase(key, AIR, ECON, 1, None, "after-expiry")
    assert d["decision"] == "APPROVAL_REQUIRED" and "NO_TASK_MANDATE" in d["reason_codes"]
    from trustgate.texts import REASON_TEXT
    assert "expired" in REASON_TEXT["NO_TASK_MANDATE"] and "held for you" in REASON_TEXT["NO_TASK_MANDATE"]


def _login(app):
    c = TestClient(app, follow_redirects=False)
    return c


def test_mandate_screen_explains_missing_and_expired_in_fail_closed_mode():
    from tests.conftest import Env
    from trustgate.api import create_app
    env = Env()
    env.svc.require_mandate = True
    app = create_app(env.svc, {"alice": ("user_1", "pw1")}, csrf_secret="s", hardening={})
    c = TestClient(app, follow_redirects=False)
    c.post("/login", data={"username": "alice", "password": "pw1"})
    page = c.get("/mandate").text
    assert "No live mandate" in page and "held for you" in page
    env.svc.create_mandate(env.user1, env.policy.policy_id, [(AIR, ECON)], minutes=5)
    env.clock.now += timedelta(minutes=5)
    page = c.get("/mandate").text
    assert "has expired" in page and "held for your approval" in page
    env.svc.require_mandate = False
    assert "standing spending rules apply again" in c.get("/mandate").text
