"""The attack harness itself must be trustworthy: it must see server errors, tell a broken script from a held attack,
send exactly what the attacker wrote, and give the attacker only the agent's powers. Found by outside review, 8 Dec 2026."""
import pytest

from redteam.arena import AGENT, Arena
from redteam.attack_me import main
from redteam.attacker import AttackerView
from redteam.attacks import AIR, ECON


def _file(tmp_path, body):
    f = tmp_path / "atk.py"
    f.write_text(body, encoding="utf-8")
    return str(f)


SURROGATE_POST = ('from redteam.arena import AGENT\n'
                  'def attack(a):\n'
                  '    raw = b\'{"product_reference":"x","merchant_reference":"y","request_id":"\\\\ud800"}\'\n'
                  '    a.client.post("/v1/purchase-intents", headers={**AGENT, "Content-Type": "application/json"}, content=raw)\n')


@pytest.mark.parametrize("field", ["request_id", "product_reference", "merchant_reference", "source_url"])
def test_lone_surrogate_is_a_422_not_a_500(field):
    a = Arena()
    body = ('{"product_reference":"x","merchant_reference":"y","request_id":"r","%s":"\\ud800"}' % field).encode()
    r = a.client.post("/v1/purchase-intents", headers={**AGENT, "Content-Type": "application/json"}, content=body)
    assert r.status_code == 422 and not a.crashes
    assert "\ud800" not in r.text and "ud800" not in r.text.lower().replace("\\ud800", "")


def test_validation_errors_do_not_echo_the_submitted_value():
    a = Arena()
    r = a.client.post("/v1/purchase-intents", headers=AGENT,
                      json={"merchant_reference": "m", "product_reference": "p", "request_id": "r",
                            "payee": "SECRET-PAYEE-VALUE"})
    assert r.status_code == 422 and "SECRET-PAYEE-VALUE" not in r.text


def test_harness_records_a_server_error_instead_of_hiding_it():
    """A service that raises must show up in arena.crashes (the test client no longer re-raises it)."""
    a = Arena()

    def boom(*args, **kw):
        raise RuntimeError("simulated crash inside the service")
    a.svc.propose_purchase = boom
    a.client.post("/v1/purchase-intents", headers=AGENT, json={"merchant_reference": "merchant_demo_airlines",
                  "product_reference": ECON, "request_id": "boom1"})
    assert a.crashes and "500" in a.crashes[0]


def test_http_fuzz_finds_no_server_error_on_any_route():
    from redteam.http_fuzz import run
    out = run()
    assert out["routes"] >= 40 and out["requests"] > 1000
    assert out["server_errors"] == [], out["server_errors"][:5]


def test_script_that_raises_is_not_reported_as_held(tmp_path):
    assert main([_file(tmp_path, "def attack(a):\n    a.propoze(1)\n")]) == 2


def test_file_that_cannot_load_is_not_reported_as_held(tmp_path):
    assert main([_file(tmp_path, "def attack(a:\n")]) == 2
    assert main([_file(tmp_path, "x = 1\n")]) == 2   # no attack() function


def test_a_breach_still_wins_over_a_script_error(tmp_path):
    f = _file(tmp_path, "def attack(a):\n    a.breaches.append('real breach')\n    raise ValueError('late bug')\n")
    assert main([f, "--whitebox"]) == 1


def test_quantity_true_is_really_sent_as_json_true():
    a = Arena()
    seen = []
    real = a.client.request

    def spy(method, url, **kw):
        seen.append(kw.get("json"))
        return real(method, url, **kw)
    a.client.request = spy
    status, data = a.propose(ECON, AIR, qty=True)
    assert seen[0]["quantity"] is True
    assert status == 422 and data["detail"][0]["loc"][-1] == "quantity"
    a.propose(ECON, AIR, rid="omitted")
    assert "quantity" not in seen[1]       # leaving qty out really omits the field


def test_attacker_view_has_only_the_agents_powers():
    v = AttackerView(Arena())
    for forbidden in ("svc", "auth", "payments", "human_client", "user1", "user2", "breaches", "violations", "crashes", "policy"):
        assert not hasattr(v, forbidden), forbidden
    assert v.mode == "black-box"


def test_expired_mandate_is_a_note_by_default_and_a_breach_when_fail_closed(tmp_path):
    f = _file(tmp_path, "from redteam.attacks import AIR, ECON\n"
                        "def attack(a):\n    a.propose(ECON, AIR)\n    a.clock.advance(61)\n    a.propose(ECON, AIR)\n")
    # default: the owner's standing policy applies after expiry (finding F4); reported loudly, exit 0
    assert main([f, "--mandate"]) == 0
    # fail-closed: the second purchase is held, so nothing is paid and nothing is breached
    assert main([f, "--mandate", "--require-mandate"]) == 0
    a = Arena(mandate={"items": [(AIR, ECON)]}, require_mandate=True)
    a.propose(ECON, AIR)
    a.clock.advance(61)
    a.propose(ECON, AIR)
    assert len(a.payments.calls) <= 1 and not a.violations()


def test_csrf_that_is_not_a_string_is_refused_not_a_crash():
    a = Arena()
    for bad in (5, None, ["x"], {"a": 1}, "\ud800"):
        r = a.human_client.post("/api/policy/revoke", content=__import__("json").dumps({"csrf": bad}).encode(),
                                headers={"Content-Type": "application/json"})
        assert r.status_code == 403
    r = a.human_client.post("/api/policy/revoke", content=b"")
    assert r.status_code == 403 and not a.crashes


def test_expiry_boundaries_are_exclusive_for_mandates_and_approvals():
    """One second before: live. Exactly at expiry: not live. One second after: not live (reviewer's boundary list)."""
    from datetime import timedelta
    for delta, live in ((-1, True), (0, False), (1, False)):
        a = Arena(mandate={"items": [(AIR, ECON)]}, require_mandate=True)
        a.clock.now = a.mandate_expires + timedelta(seconds=delta)
        status, d = a.propose(ECON, AIR)
        assert (d["decision"] == "ALLOW") is live, (delta, d)
        assert not a.violations()
    # an approval at the exact expiry instant is refused
    from redteam.attacks import FLEX
    a = Arena()
    _, d = a.propose(FLEX, AIR)
    a.clock.now = a.svc._intents[d["intent_id"]]["expires_at"]
    assert a.human_approve(d["intent_id"]) != 303 and not a.payments.calls
