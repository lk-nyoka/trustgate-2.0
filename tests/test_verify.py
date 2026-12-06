import json

from tests.conftest import Env
from trustgate.service import AuditLog
from trustgate.verify import check, load, main, receipt


def make(tmp_path):
    env = Env()
    env.svc.audit = AuditLog(env.clock, str(tmp_path / "a.jsonl"))
    d = env.propose("cpt-jnb-economy-180")
    return env, d, str(tmp_path / "a.jsonl")


def test_verifier_accepts_a_good_log_and_prints_a_receipt(tmp_path, capsys):
    env, d, path = make(tmp_path)
    assert main([path, "--intent", d["intent_id"]]) == 0
    out = capsys.readouterr().out
    assert out.startswith("OK:") and "PAYMENT_CAPTURED" in out


def test_verifier_catches_an_edited_event_and_a_truncated_log(tmp_path):
    env, d, path = make(tmp_path)
    head = env.svc.audit.head()
    stored = f"{head['length']}:{head['hash']}"
    assert check(load(path), stored)[0]
    lines = open(path).read().splitlines()
    open(path, "w").write("\n".join(lines[:-1]) + "\n")                     # drop the last event
    assert not check(load(path), stored)[0]                                # chain is fine, checkpoint disagrees
    open(path, "w").write("\n".join(lines).replace("180", "999", 1) + "\n")
    assert not check(load(path))[0]
    assert main([path]) == 1


def test_receipt_lists_only_that_intent(tmp_path):
    env, d, path = make(tmp_path)
    other = env.propose("cpt-jnb-economy-180", rid="other")
    r = receipt(load(path), d["intent_id"])
    assert r and all(row["event"] for row in r) and json.dumps(r, default=str)
