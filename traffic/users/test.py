"""Innocent users for the TEST set. Different habits, timing, tasks and mix from traffic/users/tune.py.

Do not run this before the parameters are frozen and tagged, except for the crash check in tests/test_g4.py, which
reports nothing but whether it runs."""
from traffic.common import Actor
from src.common.web import Req

DEAD = [f"/{a}/{b}" for a in ("archive-2023", "campaign", "media", "store") for b in ("index", "spring", "lamps", "winter", "team", "jobs")]


class Person(Actor):
    kind = "shopper"
    account, device, finish = 0.8, 0.65, 0.8
    gap = (2, 11)
    often = (1, 3)                      # how many times per visit the odd habit shows

    def setup(self):
        r = self.r
        self.user = f"user{r.randrange(len(self.s.app.users)):03d}" if r.random() < self.account else None
        self.patient = r.random() < self.finish
        if self.user and r.random() < self.device:
            g = self.s.gate.group_of(Req("GET", "/", {}, {"User-Agent": self.ua, "Accept-Language": self.lang}, {}, {}, self.addr))
            self.cookies["dev"] = self.s.gate.trust(self.user, g)
        self.plan = r.choice(["buy", "look", "profile", "orders"])

    def wait(self):
        lo, hi = self.gap
        w = self.r.uniform(lo, hi)
        return w * 5 if self.r.random() < .07 else w            # now and then someone walks away for a while

    def habit(self):
        return
        yield

    def goal(self):
        """One task, done as a person would, following the pages."""
        steps = {"buy": ["/items", "/items?page=2", "/items/12"], "look": ["/items", "/items/4", "/items/9", "/help"],
                 "profile": ["/account", "/"], "orders": ["/account", "/api/orders"]}[self.plan]
        for p in steps:
            if self.blocked():
                return
            self.get(p)
            yield self.wait()
        if self.blocked():
            return
        if self.plan == "buy" and self.user:
            self.do("POST", "/api/orders", {"item": 12})
        elif self.plan == "profile" and self.user:
            self.do("PUT", "/api/address", {"value": f"{self.r.randrange(1, 99)} Garden Lane"})
        elif self.plan == "orders" and "/api/orders/" in self.links[0]:
            self.follow()
        self.plan = self.r.choice(["buy", "look", "profile", "orders"])

    def blocked(self):
        return self.offered() or self.closed()

    def respond(self):
        if self.closed():
            yield 45
            self.get("/")
        elif self.user and self.patient:
            yield self.r.uniform(10, 45)
            if self.r.random() < .15:
                self.verify(self.user, good=False)
                yield self.r.uniform(4, 12)
            self.verify(self.user)
        else:
            yield 20
            self.get("/")

    def run(self):
        self.get(self.r.choice(["/", "/items"]))
        yield self.wait()
        if self.user and self.r.random() < .75:
            self.login(self.user)
            yield self.wait()
        left = self.r.randint(*self.often)
        while True:
            yield from self.goal()
            yield self.wait()
            if self.blocked():
                yield from self.respond()
            elif left and self.r.random() < .5:
                left -= 1
                yield from self.habit()
            yield self.wait()


class OldBookmarks(Person):
    kind = "old_bookmarks"

    def habit(self):
        for p in self.r.sample(DEAD, self.r.randrange(3, 13)):
            self.get(p)
            yield self.r.uniform(.4, 5)


class MobileRoamer(Person):
    kind, device = "mobile_roamer", 0.5

    def habit(self):
        self.addr = f"100.{self.r.randrange(64, 128)}.{self.r.randrange(256)}.{self.r.randrange(256)}"
        self.get("/")
        yield 1


class PriceBot(Person):
    """A customer's own script that checks prices."""
    kind, account, device, finish, gap = "price_script", 1.0, 0.6, 0.4, (.5, 2)
    often = (8, 15)

    def setup(self):
        self.ua = "curl/8.15"
        super().setup()

    def habit(self):
        for i in self.r.sample(range(1, 56), 30):
            self.get(f"/items/{i}")
            yield self.r.uniform(.05, .4)


class Forgetful(Person):
    kind, account = "forgetful", 1.0

    def habit(self):
        for _ in range(self.r.randrange(1, 7)):
            self.login(self.user, password="was-it-this")
            yield self.r.uniform(2, 9)
        self.login(self.user)


class ScreenReader(Person):
    """Opens the links of a page in quick succession."""
    kind = "screen_reader"

    def habit(self):
        self.get("/items")
        for h in list(self.links):
            self.get(h)
            yield self.r.uniform(.2, .8)


class NightShift(Person):
    kind = "night_shift"

    def habit(self):
        for p in self.r.sample(DEAD, 3):
            self.get(p)
            yield 2


class LinkPreview(Person):
    """A chat app or add-on fetches every address in a page."""
    kind = "link_preview"

    def habit(self):
        self.get("/")
        for h in self.links + self.hidden:
            self.get(h)
            yield .02


class Punctuation(Person):
    kind = "punctuation"

    def habit(self):
        self.get("/search", query={"q": self.r.choice(["women's or men's", "'and then' poster", "drop table lamp", "50% off; ls-20 lamp"])})
        yield 2


class ImpatientReloader(Person):
    kind, gap = "reloader", (3, 25)

    def habit(self):
        p = self.r.choice(self.links)
        for _ in range(self.r.randrange(3, 15)):
            self.get(p)
            yield .3


KINDS = [Person, Person, Person, Person, OldBookmarks, OldBookmarks, MobileRoamer, PriceBot, Forgetful, ScreenReader, NightShift, LinkPreview, Punctuation, ImpatientReloader]
