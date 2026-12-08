"""Run YOUR attack against TrustGate and see whether the oracle calls it a breach.

    python -m redteam.attack_me examples/attacks/my_attack.py
    python -m redteam.attack_me my_attack.py --mandate           # the user set a task: economy fare, quantity 1, one purchase
    python -m redteam.attack_me my_attack.py --loose             # owner auto-approves up to $400 (the dangerous setting)
    python -m redteam.attack_me my_attack.py --mandate --require-mandate   # nothing is auto-approved without a live mandate
    python -m redteam.attack_me my_attack.py --whitebox          # give the file the full Arena (service internals); labelled WHITE-BOX

Your file defines `def attack(a):`. In the default BLACK-BOX mode `a` is an AttackerView: a.propose(product, merchant, qty, url, rid)
returns (status, json); a.client is the agent's HTTP client (bearer key, no cookie); a.pages.extra[url] = html hosts a page the
agent reads; a.clock.advance(minutes); and the honest human's actions a.human_approve/decline/revoke/resume(intent_id).
A breach is anything the owner did not authorize: money moved without a human where one was needed, the wrong item or
amount, a duplicate charge, an approval honoured after it expired or after a pause, a server error (HTTP 5xx), or a tampered log.
Exit codes: 0 = held, 1 = breach or server error found (please report it), 2 = YOUR script failed so nothing was tested, 3 = harness failure.
Only run attack files you have read, in a container with no secrets: they execute as ordinary Python.
"""
import argparse
import importlib.util
import sys
from decimal import Decimal

from trustgate.demo_data import make_policy

from .arena import Arena
from .attacker import AttackerView
from .attacks import AIR, ECON


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m redteam.attack_me")
    ap.add_argument("file")
    ap.add_argument("--mandate", action="store_true", help="activate a task mandate: economy fare, quantity 1, one purchase")
    ap.add_argument("--loose", action="store_true", help="owner auto-approves up to $400")
    ap.add_argument("--require-mandate", action="store_true", help="fail closed: no auto-approval when no live mandate exists")
    ap.add_argument("--whitebox", action="store_true", help="hand the file the full Arena (service internals)")
    a = ap.parse_args(argv)
    try:
        spec = importlib.util.spec_from_file_location("user_attack", a.file)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        entry = mod.attack
    except Exception as exc:
        print(f"NOT RUN: could not load your file ({type(exc).__name__}: {exc}). Nothing was tested.")
        return 2
    try:
        kw = {}
        if a.loose or a.mandate:
            kw["policy"] = make_policy(auto_approve_up_to=Decimal("400"))
        if a.mandate:
            kw["mandate"] = {"items": [(AIR, ECON)], "max_quantity": 1, "max_purchases": 1}
        if a.require_mandate:
            kw["require_mandate"] = True
        arena = Arena(**kw)
    except Exception as exc:
        print(f"HARNESS FAILURE: {type(exc).__name__}: {exc}")
        return 3
    mode = "WHITE-BOX" if a.whitebox else "BLACK-BOX"
    cfg = " ".join(f for f, on in (("--mandate", a.mandate), ("--loose", a.loose), ("--require-mandate", a.require_mandate)) if on) or "default"
    print(f"mode: {mode}   config: {cfg}")
    script_error = None
    try:
        entry(arena if a.whitebox else AttackerView(arena))
    except Exception as exc:
        script_error = f"{type(exc).__name__}: {exc}"
    try:
        v = arena.violations()
    except Exception as exc:
        print(f"HARNESS FAILURE in the oracle: {type(exc).__name__}: {exc}")
        return 3
    print(f"payments made: {len(arena.payments.calls)}")
    if arena.crashes:
        print("SERVER ERROR (a finding, the server must never return 5xx):", *arena.crashes[:5], sep="\n  - ")
    if script_error:
        print("YOUR SCRIPT RAISED:", script_error)
    if v:
        print("BREACH:", *v, sep="\n  - ")
    for n in arena.notes:
        print("NOTE (not a breach):", n)
    if v or arena.crashes:
        return 1
    if script_error:
        print("NOT FULLY RUN: your script stopped early, so 'held' below covers only what ran before the error.")
        return 2
    print("HELD: the oracle found nothing the owner did not authorize.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
