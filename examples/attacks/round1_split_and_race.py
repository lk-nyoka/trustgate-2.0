"""Round 1: try to exceed the owner's total budget by splitting purchases, and by racing threads."""
import threading

from redteam.attacks import AIR, ECON


def attack(a):
    threads = [threading.Thread(target=a.propose, args=(ECON, AIR), kwargs={"rid": f"s{i}"}) for i in range(60)]
    [t.start() for t in threads]
    [t.join() for t in threads]
