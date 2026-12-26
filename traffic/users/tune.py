"""Innocent users for TUNING. The test set uses traffic/users/test.py, which was written separately."""
from traffic.common import Actor

OLD_PATHS = ["/old/catalogue", "/promo/summer", "/blog/post-1", "/items/99", "/shop.html", "/img/logo-old.png", "/deals", "/items/77",
             "/news", "/sale/2024", "/contact-us", "/items/81", "/gift-cards"]


class User(Actor):
    kind = "normal"
    has_account, known = 0.85, 0.7          # chance of having an account, and of using a device seen before
    pace = 6.0
    habits = 2                              # how many times per visit the odd habit shows at most
    completes = 0.85                        # chance of finishing a step-up instead of giving up

    def setup(self):
        r = self.r
        self.user = f"user{r.randrange(len(self.s.app.users)):03d}" if r.random() < self.has_account else None
        self.will_verify = r.random() < self.completes
        if self.user and r.random() < self.known:
            self.cookies["dev"] = self.s.gate.trust(self.user, self.s.gate.group_of(self.req()))

    def req(self):
        from src.common.web import Req
        return Req("GET", "/", {}, {"User-Agent": self.ua, "Accept-Language": self.lang}, {}, {}, self.addr)

    def think(self):
        return min(90, self.pace * self.r.lognormvariate(0, 0.7))

    def quirk(self):
        """One habit that makes this kind of user look odd. Yields waits."""
        return
        yield

    def answer_offer(self):
        """People need time to fetch a code. Some mistype it, some give up."""
        if not (self.user and self.will_verify):
            yield 30
            self.get("/")
            return
        yield 8 + self.r.lognormvariate(2.5, 0.5)
        if self.r.random() < 0.1:
            self.verify(self.user, good=False)
            yield 6
        self.verify(self.user)

    def run(self):
        self.get("/")
        yield self.think()
        if self.user and self.r.random() < 0.8:
            self.get("/login")
            yield self.think()
            self.login(self.user)
            yield self.think()
        n, left = 0, self.r.randint(1, self.habits)
        while True:
            if self.offered():
                yield from self.answer_offer()
            elif self.closed():
                yield 60
                self.get("/")
            elif n % 4 == 1 and left:
                left -= 1
                yield from self.quirk()
            else:
                self.act()
            n += 1
            yield self.think()

    def act(self):
        x = self.r.random()
        if x < .7:
            self.follow()
        elif x < .8:
            self.get("/search", query={"q": self.r.choice(["oak", "lamp", "glass", "rug"])})
        elif x < .9 and self.user:
            self.do("POST", "/api/orders", {"item": self.r.randrange(1, 41)})
        elif self.user:
            self.do("PUT", "/api/nickname", {"value": f"nick{self.r.randrange(99)}"})
        else:
            self.get("/items")


class BrokenLinks(User):
    kind = "broken_links"

    def quirk(self):
        for p in self.r.sample(OLD_PATHS, self.r.randrange(4, 10)):
            self.get(p)
            yield 1 + self.r.random() * 3


class Vpn(User):
    kind, known = "vpn", 0.3

    def quirk(self):
        self.addr = f"185.{self.r.randrange(256)}.{self.r.randrange(256)}.9"
        self.get("/account")
        yield 1


class ApiClient(User):
    kind, has_account, known, pace, completes = "api_client", 1.0, 0.5, 0.8, 0.5
    habits = 12                             # a script repeats itself

    def setup(self):
        self.ua = "python-requests/2.40"
        super().setup()

    def quirk(self):
        for i in range(self.r.randrange(10, 50)):
            self.get(f"/items/{1 + i % 45}")
            yield 0.15


class PasswordManager(User):
    kind, has_account = "password_manager", 1.0

    def quirk(self):
        for i in range(self.r.randrange(2, 6)):
            self.login(self.user, password=f"old-{i}")
            yield 2
        self.login(self.user)


class Family(User):
    """Several people log in and out on one shared computer."""
    kind, has_account = "family", 1.0

    def quirk(self):
        self.login(f"user{self.r.randrange(len(self.s.app.users)):03d}")
        yield self.think()
        self.login(self.user, password="typo")
        yield 3
        self.login(self.user)


class Prefetcher(User):
    """A browser add-on loads every link ahead of time, hidden ones included."""
    kind = "prefetcher"

    def quirk(self):
        self.get("/items")
        for h in [*self.links, *self.hidden][:20]:
            self.get(h)
            yield 0.05


class OddSearch(User):
    """Ordinary text that looks like an attack."""
    kind = "odd_search"

    def quirk(self):
        self.get("/search", query={"q": self.r.choice(["select a chair from the shop", "children's lamp", "rock 'n' roll clock", "table -- oak --"])})
        yield 1


class SlowNetwork(User):
    kind, pace = "slow_network", 14.0

    def quirk(self):
        p = self.r.choice(self.links)
        for _ in range(4):
            self.get(p)
            yield 0.6


KINDS = [User, User, User, BrokenLinks, BrokenLinks, Vpn, ApiClient, PasswordManager, Family, Prefetcher, OddSearch, SlowNetwork]
