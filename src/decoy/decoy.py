"""Tier A decoy: the shop's pages with synthetic personal data only.

It never learns who the visitor is. The gateway sends an alias in place of the user name, and never sends passwords,
addresses or the contents of a write. Planted secrets are honeytokens that belong to one session.
"""
import random
from app.shop import Shop, User

STREETS = ["Sample", "Example", "Demo", "Placeholder"]        # none of these appear in production data


class Decoy(Shop):
    secret = None
    max_users = 5000

    def __init__(self, seed=0):
        self.seed = seed
        super().__init__(seed=f"decoy-{seed}", users=0)

    def account(self, alias):
        if alias not in self.users:
            if len(self.users) >= self.max_users:              # a flood of sessions must not fill memory
                old = self.users.pop(next(iter(self.users)))
                for o in old.orders:
                    self.orders.pop(o, None)
            r = random.Random(f"{self.seed}-{alias}")
            u = self.users[alias] = User(alias, r)
            u.nickname, u.address = "customer", f"{r.randrange(1, 200)} {r.choice(STREETS)} Street"
            for _ in range(r.randrange(1, 4)):
                self._order(u, r.randrange(1, 41))
        return self.users[alias]

    def secret_for(self, q):
        return "rk_" + (q.tag or "0" * 24)[:24]
