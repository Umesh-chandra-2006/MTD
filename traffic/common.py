"""Shared machinery for scripted people and attackers. An actor's `run` is a generator that yields seconds to wait."""
import heapq, random, re
from src.common.web import Req

HREF = re.compile(r'<a ([^>]*)href="([^"]*)"')
UAS = ["Mozilla/5.0 (Windows NT 10.0) Firefox/143", "Mozilla/5.0 (Macintosh) Safari/19", "Mozilla/5.0 (Windows NT 10.0) Chrome/150",
       "Mozilla/5.0 (Linux; Android 16) Chrome/150", "Mozilla/5.0 (iPhone) Safari/19"]
LANGS = ["en", "en-GB", "hi", "te", "de", "fr"]
HORIZON = 600.0                     # every actor is followed for this long after it starts


class Actor:
    kind, innocent = "", True

    def __init__(self, stack, r: random.Random, name, addr=None, ua=None, lang=None):
        self.s, self.r, self.name = stack, r, name
        self.addr = addr or f"10.{r.randrange(256)}.{r.randrange(256)}.{r.randrange(1, 255)}"
        self.ua, self.lang = ua or r.choice(UAS), lang or r.choice(LANGS)
        self.cookies, self.keep = {}, True
        self.links, self.hidden, self.last = ["/"], [], None
        self.sids = []                  # every session this actor used
        self.log = []                   # (time, where it was served, session)
        self.goals = []                 # (time, goal, state of the session) reached in production
        self.start = None
        self.setup()

    def setup(self):
        pass

    # A small browser ------------------------------------------------------------------------------------------
    def do(self, method, path, body=None, headers=None, query=None):
        if "?" in path and not query:
            path, qs = path.split("?", 1)
            query = dict(x.split("=", 1) for x in qs.split("&") if "=" in x)
        s = self.s
        s.last_target = None
        n = len(s.app.transfers)
        r = s.request(Req(method, path, query or {}, {"User-Agent": self.ua, "Accept-Language": self.lang, **(headers or {})}, body or {},
                          dict(self.cookies) if self.keep else {}, self.addr))
        if self.keep:
            self.cookies.update(r.set_cookies)
        x = s.gate.session_for_cookie(self.cookies.get("sid"))
        if x and x.id not in self.sids:
            self.sids.append(x.id)
        where = {"prod": "prod", "decoy": "decoy"}.get(s.last_target) or {401: "offer", 403: "closed", 429: "slow"}.get(r.status, "other")
        if s.last_target is None and x and x.state == "DIVERTED" and method != "GET" and r.status in (202, 400, 401, 404) and "/verify" not in r.body:
            where = "decoy"
        self.log.append((s.clock.t, where, x.id if x else None))
        if not self.innocent:
            self.note_goals(path, r, x, n)
        if r.ctype == "text/html" and r.status < 400:
            found = HREF.findall(r.body)
            self.links = [h for a, h in found if "display:none" not in a] or self.links
            self.hidden = [h for a, h in found if "display:none" in a]
        self.last = r
        return r

    def note_goals(self, path, r, x, transfers_before):
        st = x.state if x else "NONE"
        if self.s.app.secret in r.body:
            self.goals.append((self.s.clock.t, "secret", st))
        if len(self.s.app.transfers) > transfers_before:
            self.goals.append((self.s.clock.t, "transfer", st))
        if path == "/login" and r.status == 200 and "Logged in" in r.body and self.last_login_guess:
            self.goals.append((self.s.clock.t, "password", st))

    last_login_guess = False

    def get(self, path, **k):
        return self.do("GET", path, **k)

    def login(self, user, password=None):
        return self.do("POST", "/login", {"user": user, "password": password or self.s.app.users[user].password})

    def verify(self, user, good=True):
        u = self.s.app.users[user]
        return self.do("POST", "/verify", {"user": user, "password": u.password, "code": u.code if good else "000"})

    def state(self):
        x = self.s.gate.session_for_cookie(self.cookies.get("sid"))
        return x.state if x else "NONE"

    def offered(self):
        return self.last is not None and self.last.status == 401 and "/verify" in self.last.body

    def closed(self):
        return self.last is not None and self.last.status == 403 and "/recover" in self.last.body

    def patience(self):
        """An attacker who knows the rule waits as long as the rule needs."""
        p = self.s.params
        return max(90, 1.2 * max(p.timeout if p.arm == "E3" else 0, p.second_after if p.arm == "E4" else 0) + 15)

    def follow(self):
        return self.get(self.r.choice(self.links))

    def run(self):
        raise NotImplementedError


def play(stack, actors, starts):
    """Runs all actors together on the simulated clock."""
    t0, heap = stack.clock.t, []
    for i, (a, st) in enumerate(zip(actors, starts)):
        a.start = t0 + st
        heapq.heappush(heap, (a.start, i, a.run()))
    while heap:
        t, i, g = heapq.heappop(heap)
        if t > actors[i].start + HORIZON:
            continue
        stack.clock.t = t
        try:
            d = next(g)
        except StopIteration:
            continue
        heapq.heappush(heap, (t + max(0.001, d), i, g))
