"""A restart must not reset budgets, approvals, mandates or policy state."""
import json
from decimal import Decimal

import pytest

from tests.conftest import Env
from trustgate.demo_data import DictPages, make_policy
from trustgate.registry import demo_registry
from trustgate.service import ApprovalError, TrustService

AIR = "merchant_demo_airlines"


def boot(env, tmp_path, policy=None):
    """A fresh process: new service object, same files, same clock, same credentials."""
    return TrustService(demo_registry(), {env.policy.policy_id: policy or make_policy()}, env.auth, env.payments,
                        DictPages(), env.clock, audit_path=str(tmp_path / "a.jsonl"), state_path=str(tmp_path / "s.json"))


def start(tmp_path, policy=None):
    env = Env(policy=policy)
    env.svc = boot(env, tmp_path, policy)
    return env


def test_budget_spent_before_a_restart_still_counts_after_it(tmp_path):
    env = start(tmp_path, make_policy(max_total_spend=Decimal("400")))
    assert env.propose("cpt-jnb-economy-180")["state"] == "CAPTURED"      # $180
    assert env.propose("cpt-jnb-economy-180")["state"] == "CAPTURED"      # $360
    env.svc = boot(env, tmp_path, make_policy(max_total_spend=Decimal("400")))
    d = env.propose("cpt-jnb-economy-180")                                  # $540 would exceed $400
    assert d["decision"] == "BLOCK" and len(env.payments.calls) == 2


def test_a_held_approval_survives_a_restart_and_can_still_be_approved_once(tmp_path):
    env = start(tmp_path)
    d = env.propose("cpt-jnb-flex-320")
    assert d["state"] == "HELD_FOR_APPROVAL"
    env.svc = boot(env, tmp_path)
    assert env.svc.intent_for_user("user_1", d["intent_id"])["state"] == "HELD_FOR_APPROVAL"
    env.svc.approve(env.user1, d["intent_id"])
    assert len(env.payments.calls) == 1
    env.svc = boot(env, tmp_path)
    with pytest.raises(ApprovalError):
        env.svc.approve(env.user1, d["intent_id"])                          # not payable twice, even across restarts
    assert len(env.payments.calls) == 1


def test_the_same_request_id_is_still_idempotent_after_a_restart(tmp_path):
    env = start(tmp_path)
    first = env.propose("cpt-jnb-economy-180", rid="same")
    env.svc = boot(env, tmp_path)
    again = env.propose("cpt-jnb-economy-180", rid="same")
    assert again["intent_id"] == first["intent_id"] and len(env.payments.calls) == 1


def test_a_task_mandate_and_a_pause_survive_a_restart(tmp_path):
    env = start(tmp_path)
    env.svc.create_mandate(env.user1, env.policy.policy_id, [(AIR, "cpt-jnb-economy-180")])
    env.svc.revoke_policy(env.user1, env.policy.policy_id)
    env.svc = boot(env, tmp_path)
    assert env.svc.mandate_status(env.policy.policy_id)["active"]
    assert env.svc.policies[env.policy.policy_id].status == "REVOKED"
    assert env.propose("cpt-jnb-economy-180")["decision"] == "BLOCK"


def test_a_payment_in_flight_at_the_crash_is_unknown_and_counts_as_spent(tmp_path):
    env = start(tmp_path)
    d = env.propose("cpt-jnb-flex-320")
    path = tmp_path / "s.json"
    state = json.loads(path.read_text())
    # simulate: approval recorded, process died before the PayPal result was written
    for k, v in state["intents"].items():
        if k == d["intent_id"]:
            v["state"] = "APPROVED"
    path.write_text(json.dumps(state))
    env.svc = boot(env, tmp_path)
    assert env.svc.intent_for_user("user_1", d["intent_id"])["state"] == "PAYMENT_UNKNOWN"
    assert env.svc._captured(env.policy.policy_id) == Decimal("320")


def test_a_missing_state_file_with_an_existing_audit_log_is_refused(tmp_path):
    env = start(tmp_path)
    env.propose("cpt-jnb-economy-180")
    (tmp_path / "s.json").unlink()
    with pytest.raises(RuntimeError):
        boot(env, tmp_path)   # audit has history, state is gone: starting fresh would forget the spend


def test_a_rolled_back_state_file_is_refused(tmp_path):
    env = start(tmp_path)
    env.propose("cpt-jnb-economy-180")
    old = (tmp_path / "s.json").read_text()
    env.propose("cpt-jnb-economy-180")
    (tmp_path / "s.json").write_text(old)        # roll the state back to before the second payment
    with pytest.raises(RuntimeError):
        boot(env, tmp_path)


def test_unknown_types_in_a_state_file_are_not_instantiated(tmp_path):
    env = start(tmp_path)
    env.propose("cpt-jnb-economy-180")
    state = json.loads((tmp_path / "s.json").read_text())
    state["mandates"] = {"__dc": "os.system", "f": {}}
    (tmp_path / "s.json").write_text(json.dumps(state))
    with pytest.raises(ValueError):
        boot(env, tmp_path)


def test_an_expired_mandate_stays_expired_after_a_restart_and_fail_closed_holds(tmp_path):
    from datetime import timedelta
    env = start(tmp_path, make_policy(auto_approve_up_to=Decimal("400")))
    env.svc.create_mandate(env.user1, env.policy.policy_id, [(AIR, "cpt-jnb-economy-180")], minutes=60)
    env.clock.now += timedelta(minutes=60)          # exactly at expiry: not live
    env.svc = boot(env, tmp_path, make_policy(auto_approve_up_to=Decimal("400")))
    env.svc.require_mandate = True
    assert not env.svc.mandate_status(env.policy.policy_id)["active"]
    assert env.propose("cpt-jnb-economy-180")["decision"] == "APPROVAL_REQUIRED"
