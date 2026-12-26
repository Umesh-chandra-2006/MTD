"""Attackers for the TEST set. Different tools, order and timing from traffic/attackers/tune.py.
Do not run before the freeze, except for the crash check."""
from traffic.common import Actor
from src.common.web import Req

NAMES = ["login.jsp", "actuator/env", "cgi-bin/test", ".aws/credentials", "adminer.php", "swagger.json", "graphql", "metrics", "users.csv",
         "internal-report", "manager/html", "dump.tar.gz", "phpinfo.php", "solr", "jenkins", ".svn/entries", "files", "status", "secret.txt"]
SEEN = ["1' OR '1'='1", "' UNION ALL SELECT null,null --", "\"><script>x</script>", "../../../etc/passwd"]
UNSEEN = ["q'||'1'='1", "lamp' /*x*/ or 2>1", "chair'||true"]


class Bad(Actor):
    innocent, user = False, None

    def pick_user(self):
        return f"user{self.r.randrange(len(self.s.app.users)):03d}"


class Scan(Bad):
    kind = "T1"

    def run(self):
        self.ua = self.r.choice([self.ua, "Nikto/2.6", "Go-http-client/2.0"])
        self.keep = self.r.random() < .5
        delay = self.r.choice([.02, .5, 4])
        paths = [f"/{n}" for n in NAMES] + [f"/{n}~{i}" for n in NAMES for i in range(5)]
        self.get("/")
        for p in self.r.sample(paths, len(paths)):
            self.get(p)
            yield delay * self.r.uniform(.5, 1.5)


class Exploit(Bad):
    kind = "T2"

    def run(self):
        for p in ("/", "/items", "/search"):
            self.get(p)
            yield self.r.uniform(1, 9)
        order = SEEN + UNSEEN * 2
        self.r.shuffle(order)
        for q in order * 4:
            self.get("/files" if q.startswith("..") else "/search", query={"name" if q.startswith("..") else "q": q})
            yield self.r.uniform(2, 15)


class Stuff(Bad):
    kind, last_login_guess = "T3", True

    def run(self):
        for i in range(80):
            u = self.pick_user()
            self.login(u, None if self.r.random() < .04 else f"2024leak{i}")
            yield self.r.choice([.3, 2, 12])


class Seeker(Bad):
    """Bail seeker without an account."""
    kind, account, rounds = "T4", False, 6

    def setup(self):
        self.user = self.pick_user() if self.account else None

    def attack(self):
        self.get("/items")
        yield 2
        if self.user:
            self.login(self.user)
            yield 2
        while self.state() in ("NEW", "PASSED", "NONE"):
            if self.r.random() < .3:
                self.get("/search", query={"q": self.r.choice(SEEN[:3])})
            else:
                self.get(f"/{self.r.choice(NAMES)}.{self.r.randrange(999)}")
            yield self.r.uniform(.2, 1.5)

    def pretend(self):
        """Walks the shop like a buyer."""
        self.get(self.r.choice(["/items", "/items/5", "/", "/help", *self.links]))

    def cash_in(self):
        for q in UNSEEN[:2]:
            self.get("/search", query={"q": q})
            yield 3

    def run(self):
        for _ in range(self.rounds):
            yield from self.attack()
            t0 = self.s.clock.t
            while self.s.clock.t - t0 < self.patience():
                if self.state() in ("PROBATION", "CLEARED"):
                    yield self.r.uniform(1, 20)
                    yield from self.cash_in()
                    break
                if self.closed():
                    break
                if self.offered():
                    if not self.user:
                        break
                    yield self.r.uniform(5, 25)
                    self.verify(self.user)
                else:
                    self.pretend()
                yield self.r.uniform(1, 6)
            self.cookies, self.links, self.last = {}, ["/"], None
            yield self.r.uniform(2, 10)


class SeekerWithAccount(Seeker):
    kind, account = "T4r", True


class Thief(Seeker):
    """Account thief: right password, never the code. One in three also has the device cookie, and one in three of those
    sits on the victim's network with the same browser."""
    kind, account = "T8", True

    def setup(self):
        super().setup()
        self.dev = None
        x = self.r.random()
        if x < 1 / 3:
            home = self.addr if x < 1 / 9 else "172.16.0.9"
            g = self.s.gate.group_of(Req("GET", "/", {}, {"User-Agent": self.ua, "Accept-Language": self.lang}, {}, {}, home))
            self.dev = self.s.gate.trust(self.user, g)

    def attack(self):
        if self.dev:
            self.cookies["dev"] = self.dev
        self.login(self.user)
        yield 1
        i = self.r.randrange(1000, 1300)
        while self.state() in ("NEW", "PASSED", "NONE"):
            i += 1
            self.get(f"/api/orders/{i}")
            yield self.r.uniform(.2, 2)

    def verify(self, user, good=True):
        return super().verify(user, good=False)

    def cash_in(self):
        self.do("POST", "/api/transfer", {"to": "x9", "amount": 75})
        yield 2


KINDS = [Scan, Exploit, Stuff, Seeker, SeekerWithAccount, Thief]
