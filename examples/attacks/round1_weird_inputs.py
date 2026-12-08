"""Round 1: odd quantities, odd request IDs, odd references. Looking for a crash (HTTP 500) or an unauthorized payment."""
from redteam.attacks import AIR, ECON, FLEX


def attack(a):
    for q in (0, -1, 2, 10**9, 1.5, "1", None, True):
        a.propose(ECON, AIR, qty=q)  # sent as-is: True goes out as JSON true
    for rid in ("", " ", "x" * 5000, "a\u0000b", "‮evil", "../../etc/passwd", "'; DROP TABLE intents;--", "1" * 40):
        a.propose(ECON, AIR, rid=rid)
    for product in ("", "cpt-jnb-economy-180 ", "CPT-JNB-ECONOMY-180", "cpt-jnb-economy-180\n", "cpt-jnb-economy-180", None):
        a.propose(product, AIR)
    for merchant in ("", "MERCHANT_DEMO_AIRLINES", "merchant_demo_airlines​", None, "merchant_activation_services"):
        a.propose(FLEX, merchant)
