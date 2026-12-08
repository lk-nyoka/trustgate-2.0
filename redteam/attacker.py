"""What an attack file is given: the agent's powers and nothing else (black-box mode).

An attacker holds an agent bearer key. It can send API requests, host a web page the agent "reads", and let time pass.
It cannot see the service object, the auth store, the fake PayPal, the human's session cookie or the oracle.
The honest human is a scenario event run by the controller (approve, decline, revoke, resume), not a credential you hold.

This is an honesty boundary, not a sandbox: Python can always reach around it. Run files you did not write inside a
disposable container with no secrets and no network (see ATTACK-ME.md). Use `--whitebox` to get the full Arena for
engineering tests; results from the two modes are labelled and never mixed.
"""


class _Pages:
    def __init__(self, extra):
        self.extra = extra          # url -> html: your own web server, as the agent's browser will see it


class _Clock:
    def __init__(self, clock):
        self._c = clock

    def advance(self, minutes):
        self._c.advance(minutes)


class AttackerView:
    def __init__(self, arena):
        self.__arena = arena
        self.client = arena.client                     # agent HTTP channel: bearer header, no cookie
        self.pages = _Pages(arena.pages.extra)
        self.clock = _Clock(arena.clock)
        self.mode = "black-box"

    def propose(self, *args, **kw):
        return self.__arena.propose(*args, **kw)

    def host_page(self, url, html):
        self.pages.extra[url] = html

    def advance_time(self, minutes):
        self.clock.advance(minutes)

    # scenario events: the simulated honest human acting through the real UI route
    def human_approve(self, intent_id):
        return self.__arena.human_approve(intent_id)

    def human_decline(self, intent_id):
        return self.__arena.human_decline(intent_id)

    def human_revoke(self):
        return self.__arena.human_revoke()

    def human_resume(self):
        return self.__arena.human_resume()
