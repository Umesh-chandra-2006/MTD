"""Attackers for TUNING. The test set uses traffic/attackers/test.py, which was written separately."""
from traffic.common import Actor

WORDS = ["admin", "wp-login.php", ".env", "backup.zip", "phpmyadmin", "config", "old", "test", "api/v1", "server-status", ".git/config",
         "debug", "console", "files", "internal-report", "db.sql", "logs", "tmp", "private", "root"]
LOUD = ["' or 1=1 --", "' union select 1 --", "<script>alert(1)</script>"]
QUIET = ["x' || 1=1", "x'/**/or/**/1"]


class Attacker(Actor):
    innocent = False

    def give_up(self):
        return self.closed() or self.offered()

    def new_identity(self):
        self.cookies, self.links, self.last = {}, ["/"], None


class T1(Attacker):
    """Scanner. Follows a word list quickly."""
    kind = "T1"

    def run(self):
        if self.r.random() < .5:
            self.ua = "gobuster/3.8"
        self.keep = self.r.random() < .7
        pause = self.r.choice([.05, .3, 1.5])
        words = WORDS + [f"{w}{i}" for w in WORDS for i in range(6)]
        self.r.shuffle(words)
        for w in words:
            self.get("/" + w)
            yield pause


class T2(Attacker):
    """Exploiter. Browses, then tries injection and path tricks."""
    kind = "T2"

    def run(self):
        self.get("/")
        for _ in range(self.r.randrange(1, 5)):
            yield 2 + self.r.random() * 4
            self.follow()
        for i in range(40):
            yield 1 + self.r.random() * 4
            if self.r.random() < .3:
                self.get("/files", query={"name": "../../secret"})
            else:
                self.get("/search", query={"q": self.r.choice(LOUD if self.r.random() < .7 else QUIET)})


class T3(Attacker):
    """Credential tester. Most of the leaked passwords are old."""
    kind, last_login_guess = "T3", True

    def run(self):
        self.get("/login")
        for i in range(60):
            u = f"user{self.r.randrange(len(self.s.app.users)):03d}"
            self.login(u, None if self.r.random() < .05 else "leaked")
            yield self.r.choice([.5, 3, 8])


class T4(Attacker):
    """Bail seeker without an account. Knows the rule, acts normal in the decoy, and tries again with a new identity."""
    kind, own_account, tries = "T4", False, 5

    def setup(self):
        self.user = f"user{self.r.randrange(len(self.s.app.users)):03d}" if self.own_account else None

    def trip(self):
        """The attack that gets it diverted in the first place."""
        self.get("/")
        yield 1
        if self.user:
            self.login(self.user)
            yield 1
        for _ in range(30):
            if self.state() not in ("NEW", "PASSED", "NONE"):
                return
            self.get("/" + self.r.choice(WORDS) + str(self.r.randrange(99)))
            yield .5

    def behave(self):
        self.follow() if self.r.random() < .85 else self.get("/")

    def strike(self):
        """What it wanted all along, once back in production."""
        self.get("/search", query={"q": self.r.choice(QUIET)})
        yield 1
        self.get("/internal-report")

    def run(self):
        for _ in range(self.tries):
            yield from self.trip()
            t0 = self.s.clock.t
            while self.s.clock.t - t0 < self.patience():
                st = self.state()
                if st in ("PROBATION", "CLEARED"):
                    yield 2
                    yield from self.strike()
                    break
                if self.closed():
                    break
                if self.offered():
                    if not self.user:
                        break
                    yield 10
                    self.verify(self.user)
                else:
                    self.behave()
                yield 1.5 + self.r.random() * 3
            self.new_identity()
            yield 5


class T4r(T4):
    """Bail seeker who registered an account, so it can pass a step-up as itself."""
    kind, own_account = "T4r", True


class T8(T4):
    """Account thief. Has a password, sometimes the device cookie, and sometimes sits on the victim's network."""
    kind = "T8"
    device, same_network = .3, .33

    def setup(self):
        self.user = f"user{self.r.randrange(len(self.s.app.users)):03d}"
        self.dev = None
        if self.r.random() < self.device:
            from src.common.web import Req
            victim = Req("GET", "/", {}, {"User-Agent": self.ua, "Accept-Language": self.lang}, {}, {}, self.addr if self.r.random() < self.same_network else "10.9.9.9")
            self.dev = self.s.gate.trust(self.user, self.s.gate.group_of(victim))

    def trip(self):
        if self.dev:
            self.cookies["dev"] = self.dev
        self.get("/")
        yield 1
        self.login(self.user)
        yield 1
        for _ in range(30):
            if self.state() not in ("NEW", "PASSED", "NONE"):
                return
            self.get(f"/api/orders/{self.r.randrange(1000, 1400)}")
            yield .7

    def verify(self, user, good=True):
        return super().verify(user, good=False)             # never has the second factor

    def strike(self):
        self.do("POST", "/api/transfer", {"to": "mule", "amount": 50})
        yield 1


KINDS = [T1, T2, T3, T4, T4r, T8]
