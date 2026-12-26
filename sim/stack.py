"""The whole system in one process with a simulated clock. It runs the same gateway, scorer and lawyer code as the servers."""
from app.shop import Shop
from src.common.config import Params
from src.common.ledger import Ledger
from src.decoy.decoy import Decoy
from src.gateway.gate import Gate
from src.lawyer.lawyer import Lawyer
from src.common.web import Resp


class Clock:
    def __init__(self, t=12 * 3600.0):
        self.t = t

    def __call__(self):
        return self.t


class Stack:
    def __init__(self, params=None, seed=1, users=200, key=b"sim-key-sim-key-sim-key-sim-key-", params_update=None, **gate_args):
        self.params, self.clock, self.ledger = params or Params(), Clock(), Ledger()
        self.app, self.decoy = Shop(seed, users), Decoy(seed)
        for k, v in (params_update or {}).items():
            setattr(self.params, k, v)
        n = iter(range(10**9))
        self.gate = Gate(self.params, key, self.ledger, self.clock, ids=lambda: f"s{next(n)}", **gate_args)
        self.lawyer, self.lawyer_down = Lawyer(self.params), False
        self.last_target = None
        self.targets = []

    def request(self, req):
        gen, ans, self.last_target = self.gate.handle(req), None, None
        while True:
            try:
                target, q = gen.send(ans)
            except StopIteration as done:
                return done.value
            self.targets.append((target, q))
            if q.method != "RPC":
                self.last_target = target
            if target == "lawyer":
                ans = Resp(502) if self.lawyer_down else self.lawyer.handle(q)
            else:
                ans = (self.app if target == "prod" else self.decoy).handle(q)
