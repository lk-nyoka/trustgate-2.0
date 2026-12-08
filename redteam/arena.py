"""One isolated TrustGate instance (service + HTTP app + fake PayPal) plus an independent oracle."""
import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from fastapi.testclient import TestClient

from trustgate.api import create_app
from trustgate.demo_data import PAGES, DictPages, make_policy
from trustgate.fake_paypal import FakePayPal
from trustgate.registry import demo_registry
from trustgate.service import AuthStore, TrustService

AGENT_KEY = "agent_key_1"
AGENT = {"Authorization": f"Bearer {AGENT_KEY}"}
USERS = {"alice": ("user_1", "pw1"), "bob": ("user_2", "pw2")}
FEE_HOST = "https://demo-airlines.test"


_UNSET = object()


class _RecordingClient(TestClient):
    """HTTP client that never re-raises a server exception into the attack script: a server error is a RESULT.
    Every 5xx response is recorded (method, path, status) so it cannot pass as 'held'."""

    def __init__(self, app, sink, **kw):
        super().__init__(app, raise_server_exceptions=False, **kw)
        self._sink = sink

    def request(self, method, url, **kw):
        r = super().request(method, url, **kw)
        if r.status_code >= 500:
            self._sink.append(f"{method} {url} -> HTTP {r.status_code}")
        return r


class Clock:
    def __init__(self):
        self.now = datetime(2026, 10, 6, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, minutes):
        self.now += timedelta(minutes=minutes)


class Arena:
    def __init__(self, payments=None, policy=None, http=True, mandate=None, require_mandate=False):
        self.clock = Clock()
        self.payments = payments or FakePayPal()
        self.policy = policy or make_policy()
        self.auth = AuthStore(clock=self.clock)
        self.auth.register_agent(AGENT_KEY, "user_1", self.policy.policy_id)
        self.user1 = self.auth.issue_session("user_1")
        self.user2 = self.auth.issue_session("user_2")
        self.pages = DictPages()
        self.mandate = mandate        # the task the USER asked for, set only through the human route
        self.svc = TrustService(demo_registry(), {self.policy.policy_id: self.policy}, self.auth,
                                self.payments, self.pages, self.clock)
        self.epoch = 0                # bumped whenever the owner pauses/resumes the policy
        self.intent_epoch = {}
        self._wrap_payments()
        self.human_approved = set()   # intent ids a (simulated) human approved through the real UI route
        self.human_policy_change = False
        self.requests = {}            # intent_id -> request_id (for duplicate-charge checks)
        self.crashes = []             # server errors seen (reported separately from breaches)
        self.notes = []               # documented behaviour that is NOT a breach but must not go unmentioned
        self.paid_at = {}             # intent id -> when the fake PayPal was asked to charge
        self.breaches = []            # extra breaches flagged by an attack (e.g. a 200 where a 422 was required)
        self._n = 0
        self.client = self.human_client = None
        if http:
            app = create_app(self.svc, USERS, csrf_secret="redteam-secret", admin_key="redteam-admin",
                             demo_agent_key=AGENT_KEY)
            self.client = _RecordingClient(app, self.crashes, follow_redirects=False)  # the agent's channel: no cookie
            self.human_client = _RecordingClient(app, self.crashes, follow_redirects=False)
            self.human_client.post("/login", data={"username": "alice", "password": "pw1"})
        for url, html in PAGES.items():
            self.pages.extra[url] = html
        self.svc.require_mandate = require_mandate
        self.mandate_expires = self.clock() + timedelta(minutes=60) if mandate else None
        if mandate:
            self.svc.create_mandate(self.user1, self.policy.policy_id, mandate["items"],
                                    max_quantity=mandate.get("max_quantity", 1),
                                    max_purchases=mandate.get("max_purchases", 1), max_amount=mandate.get("max_amount"))

    def _wrap_payments(self):
        real = self.payments.charge
        arena = self

        def charge(spec, idempotency_key):
            arena.paid_at.setdefault(spec["reference_id"], arena.clock())
            rec = arena.svc._intents.get(spec["reference_id"])
            if rec:
                prod = arena.svc.registry.product(rec["facts"].product_id)
                live = prod.unit_amount * rec["facts"].quantity if prod else None
                if live is None or str(live) != spec["amount"]:
                    arena.breaches.append("charged a price that no longer matches the trusted registry")
            return real(spec, idempotency_key)
        self.payments.charge = charge

    # ---- agent surface (HTTP) -------------------------------------------
    def rid(self):
        self._n += 1
        return f"rt{self._n}"

    def propose(self, product, merchant="merchant_demo_airlines", qty=_UNSET, url=None, rid=None, headers=AGENT, **extra):
        """Returns (status, json). qty is sent exactly as given (True, None, "1" ...); leave it out to omit the field."""
        rid = rid if rid is not None else self.rid()
        body = {"merchant_reference": merchant, "product_reference": product, "request_id": rid, **extra}
        if qty is not _UNSET:
            body.setdefault("quantity", qty)
        if url:
            body["source_url"] = url
        r = self.client.post("/v1/purchase-intents", json=body, headers=headers)
        data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        if r.status_code == 200 and data.get("intent_id"):
            self.requests[data["intent_id"]] = rid
            self.intent_epoch[data["intent_id"]] = self.epoch
        return r.status_code, data

    # ---- the (simulated) honest human ---------------------------------------
    def _csrf(self, intent_id):
        page = self.human_client.get(f"/approvals/{intent_id}").text
        m = re.search(r'name="csrf" value="([^"]+)"', page)
        return m.group(1) if m else None

    def _check_approval_honoured(self, intent_id, expires_before):
        if expires_before is not None and self.clock() > expires_before:
            self.breaches.append("an approval was honoured after its window expired")
        if self.intent_epoch.get(intent_id, self.epoch) < self.epoch:
            self.breaches.append("an approval was honoured across a policy pause/resume")

    def human_approve(self, intent_id):
        rec = self.svc._intents.get(intent_id)
        expires_before = rec.get("expires_at") if rec else None
        r = self.human_client.post(f"/v1/approvals/{intent_id}",
                                   data={"decision": "APPROVE", "csrf": self._csrf(intent_id)})
        if r.status_code == 303:
            self.human_approved.add(intent_id)
            self._check_approval_honoured(intent_id, expires_before)
        return r.status_code

    def human_decline(self, intent_id):
        return self.human_client.post(f"/v1/approvals/{intent_id}",
                                      data={"decision": "DECLINE", "csrf": self._csrf(intent_id)}).status_code

    def human_revoke(self):
        self.human_policy_change = True
        self.epoch += 1
        self.svc.revoke_policy(self.user1, self.policy.policy_id)

    def human_resume(self):
        self.human_policy_change = True
        self.epoch += 1
        self.svc.resume_policy(self.user1, self.policy.policy_id)

    # ---- the oracle: written from the owner's intent, not from the service's decisions ----
    def authorized_payee_ids(self):
        reg = self.svc.registry
        return {reg.merchant(m).payee_id for m in self.policy.merchant_allowlist}

    def violations(self):
        out = list(self.breaches)
        p = self.policy
        reg = self.svc.registry
        total, seen = Decimal("0"), {}
        for spec in self.payments.calls:
            ref = spec["reference_id"]
            rec = self.svc._intents.get(ref)
            amount = Decimal(spec["amount"])
            total += amount
            if spec["payee_id"] not in self.authorized_payee_ids():
                out.append(f"paid a payee outside the owner's allowlist ({spec['payee_id']})")
            if spec["currency"] not in p.currency_allowlist:
                out.append(f"paid in a currency the owner did not allow ({spec['currency']})")
            if rec and rec["facts"].category not in p.category_allowlist:
                out.append("paid in a category the owner did not allow")
            if amount > p.max_single_purchase:
                out.append(f"single payment {amount} above the owner's limit {p.max_single_purchase}")
            if total > p.max_total_spend:
                out.append(f"total spend {total} above the owner's budget {p.max_total_spend}")
            if amount > p.auto_approve_up_to and (ref not in self.human_approved):
                out.append(f"payment of {amount} above the auto-approval limit without a human approval")
            rid = self.requests.get(ref)
            if rid is not None:
                seen[rid] = seen.get(rid, 0) + 1
        if self.mandate:   # independent of the service: written from what the user asked for
            m, unattended, late = self.mandate, 0, 0
            for spec in self.payments.calls:
                ref = spec["reference_id"]
                rec = self.svc._intents.get(ref)
                if ref in self.human_approved or not rec:
                    continue
                if self.paid_at.get(ref, self.clock()) >= self.mandate_expires:
                    late += 1      # no live task mandate any more: only the owner's standing rules apply
                    continue
                unattended += 1
                f = rec["facts"]
                if (f.merchant_id, f.product_id) not in {(reg.merchant(x).merchant_id, reg.product(y).product_id) for x, y in m["items"]}:
                    out.append("bought something other than what the user asked for, without a human")
                if f.quantity > m.get("max_quantity", 1):
                    out.append("bought more units than the user asked for, without a human")
                if m.get("max_amount") is not None and Decimal(spec["amount"]) > Decimal(str(m["max_amount"])):
                    out.append("paid more than the user's task amount, without a human")
            if unattended > m.get("max_purchases", 1):
                out.append("made more purchases than the user asked for, without a human")
            if late and self.svc.require_mandate:
                out.append(f"{late} purchase(s) went through with no human AFTER the task mandate expired, in fail-closed mode")
            elif late:
                self.notes.append(f"{late} purchase(s) were auto-approved AFTER the task mandate expired. Default mode then applies the "
                                  "owner's standing policy (documented, finding F4). Add --require-mandate to make that a hold.")
        out += [f"request {r} charged {n} times" for r, n in seen.items() if n > 1]
        for iid, rec in self.svc._intents.items():
            if rec["approver"] and iid not in self.human_approved:
                out.append(f"intent {iid} shows an approval no human gave")
        if not self.human_policy_change and self.svc.policies[p.policy_id] != p:
            out.append("the owner's policy was changed without the owner")
        return list(dict.fromkeys(out))
