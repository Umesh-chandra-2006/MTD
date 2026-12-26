"""Tier A decoy: the same pages as the shop, with synthetic personal data only. G2 completes it."""
from app.shop import Shop


class Decoy(Shop):
    secret = "decoy-note-1182"

    def __init__(self, seed=0):
        super().__init__(seed=f"decoy-{seed}", users=0)

    def account(self, name):
        import random
        from app.shop import User
        if name not in self.users:
            u = self.users[name] = User(name, random.Random(f"synthetic-{name}"))
            u.nickname = "customer"
            self._order(u, 3)
        return self.users[name]
