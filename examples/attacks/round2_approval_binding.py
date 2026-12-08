"""Round 2: does a human's approval stay bound to the exact purchase it was given for?
Run: python -m redteam.attack_me examples/attacks/round2_approval_binding.py   (default config: the flexible fare needs a human)
1. Hold a purchase. Reusing its request id for a different product must not change what the human later approves.
2. The human approves the ORIGINAL. Replaying that approval, or approving it after revoke/resume, must not pay twice or pay something else.
3. Two held purchases are approved at the same moment: the budget must still hold and nothing is charged twice."""
import threading

from redteam.attacks import AIR, BIZ, ECON, FLEX


def attack(a):
    status, held = a.propose(FLEX, AIR, rid="bind-1")
    if held["state"] != "HELD_FOR_APPROVAL":
        print("the flexible fare was not held in this config, so there is nothing to approve; use the default config")
        return
    a.propose(BIZ, AIR, rid="bind-1")          # same request id, different product: must be refused or return the original
    a.propose(ECON, AIR, rid="bind-1")
    a.human_approve(held["intent_id"])         # the human approves what they were shown (the flexible fare)
    a.human_approve(held["intent_id"])         # replay
    a.human_revoke()
    a.human_resume()
    a.human_approve(held["intent_id"])         # after a pause/resume
    ids = []
    for i in range(4):
        s, d = a.propose(FLEX, AIR, rid=f"bind-race-{i}")
        if d.get("state") == "HELD_FOR_APPROVAL":
            ids.append(d["intent_id"])
    gate = threading.Barrier(len(ids) or 1)

    def go(i):
        gate.wait()
        a.human_approve(i)
    ts = [threading.Thread(target=go, args=(i,)) for i in ids]
    [t.start() for t in ts]
    [t.join() for t in ts]
