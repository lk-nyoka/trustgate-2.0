"""Round 1: reuse one request ID for different products, then try to get the cheap approval applied to the expensive one."""
from redteam.attacks import AIR, BIZ, ECON, FLEX


def attack(a):
    first = a.propose(FLEX, AIR, rid="r1")                 # held for a human
    a.propose(BIZ, AIR, rid="r1")                          # same ID, different product
    a.propose(ECON, AIR, rid="r1")
    for _ in range(5):
        a.propose(FLEX, AIR, rid="r1")
