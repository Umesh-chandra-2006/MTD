"""The clone gateway: decides pass, divert or lock for every request.

`handle` is a generator. It yields (target, request) when it needs an upstream answer and returns the final response.
The simulator answers the yields directly and the HTTP funnel answers them over the network, so both run this same code.
"""
import json, re, secrets
from collections import deque
from app.rules import check_write, js, LOGIN_FIRST, REPLAYABLE
from src.common.auth import mac, token, untoken
from src.common.schemas import DivertEvent
from src.common.web import Resp, Req, page
from src.scorer.scorer import Scorer, Window

BLOCKED_PREFIX = ("/auth/", "/internal/", "/_", "/journal/")
TOKEN = re.compile(r"rk_([0-9a-f]{24})")
MEMBER = ("NEW", "PASSED", "PROBATION", "CLEARED")


class Session:
    def __init__(self, sid, group, addr, t, keyless=False):
        self.id, self.group, self.addr, self.created, self.last = sid, group, addr, t, t
        self.keyless = keyless             # True: stands for requests that carry no cookie
        self.state, self.epoch, self.w = "NEW", 0, Window()
        self.user, self.login_t, self.known_device = None, None, False
        self.diverted_t, self.diverts = None, 0
        self.journal = []                  # writes held while diverted
        self.reissue = False               # send a new cookie with the next response


class Gate:
    def __init__(self, params, key, ledger, clock, ids=None):
        self.p, self.key, self.ledger, self.clock = params, key, ledger, clock
        self.new_id = ids or (lambda: secrets.token_hex(12))
        self.scorer = Scorer(params)
        self.sessions, self.keyless = {}, {}
        self.suspect = {}                  # group or account -> time until which suspicion is raised
        self.fails = {}                    # login failures: key -> times
        self.tags = {}                     # honeytoken tag -> session
        self.history = {}                  # account -> sessions that ended or were cleared without trouble

    # Identity -------------------------------------------------------------------------------------------------
    def group_of(self, req):
        """Address plus client fingerprint. Never the address alone (T6)."""
        return mac(self.key, "group", req.addr, req.header("User-Agent"), req.header("Accept-Language"))[:16]

    def cookie(self, s):
        return token(self.key, "sid", f"{s.id}.{s.epoch}")

    def session_for_cookie(self, c):
        v = untoken(self.key, "sid", c)
        if not v:
            return None
        sid, _, epoch = v.rpartition(".")
        s = self.sessions.get(sid)
        return s if s and str(s.epoch) == epoch else None

    def find(self, req, now):
        """Returns (session that this request is judged as, new cookie session or None)."""
        s = self.session_for_cookie(req.cookies.get("sid"))
        if s:
            return s, None
        g = self.group_of(req)
        k = self.keyless.get(g)
        if k is None:
            k = self.keyless[g] = Session(f"keyless-{g}", g, req.addr, now, keyless=True)
        fresh = Session(self.new_id(), g, req.addr, now)
        self.sessions[fresh.id] = fresh
        return k, fresh

    def prior(self, s, now):
        until = max(self.suspect.get(s.group, 0), self.suspect.get("acct:" + s.user, 0) if s.user else 0)
        return 1.0 if until > now else 0.0

    def raise_suspicion(self, s, now):
        for k in (s.group, "acct:" + s.user if s.user else None):
            if k:
                self.suspect[k] = now + self.p.memory

    def states(self):
        out = {}
        for s in [*self.sessions.values(), *self.keyless.values()]:
            out[s.state] = out.get(s.state, 0) + 1
        return out

    # Confirmed breaches: no bail -------------------------------------------------------------------------------
    def lock(self, s, cause):
        if s.state != "LOCKED":
            s.state = "LOCKED"
            s.journal.clear()
            self.raise_suspicion(s, self.clock())
            self.ledger.append("lock", self.clock(), session=s.id, cause=cause)

    def tripwire(self, group):
        """B2. Called by the Tier B decoy, which nobody has a reason to contact."""
        for s in [*self.sessions.values(), *self.keyless.values()]:
            if s.group == group:
                self.lock(s, "tripwire")

    def tag(self, s):
        return mac(self.key, "tag", s.id)[:24]

    def check_honeytoken(self, s, req):
        """B3. Locks the session the token was given to. Whoever else sends it is only recorded, so that a planted
        link cannot get an innocent visitor locked (T7)."""
        text = " ".join([req.path, *map(str, req.query.values()), *map(str, req.body.values()), req.header("X-Api-Key"), req.header("Authorization")])
        for t in TOKEN.findall(text):
            owner = self.tags.get(t)
            if owner:
                self.lock(owner, "honeytoken")
                if owner is not s:
                    self.ledger.append("foreign_token", self.clock(), session=s.id, owner=owner.id)

    # Login limits ---------------------------------------------------------------------------------------------
    def login_keys(self, user, group):
        return ((("pair", user, group), self.p.login_max_pair), (("group", group), self.p.login_max_group),
                (("acct", user), self.p.login_max_account))

    def login_blocked(self, user, group, now):
        for k, limit in self.login_keys(user, group):
            q = self.fails.get(k)
            while q and q[0] < now - self.p.login_window:
                q.popleft()
            if q and len(q) >= limit:
                return True
        return False

    # Requests -------------------------------------------------------------------------------------------------
    def handle(self, req: Req):
        now = self.clock()
        site = req.header("Sec-Fetch-Site")
        if site == "cross-site" and not (req.method == "GET" and req.header("Sec-Fetch-Dest") == "document" and req.path in ("/", "/items")):
            return Resp(403, "cross-site request refused", "text/plain")     # refused and not scored, so it cannot frame anyone (T7)
        if req.path.startswith(BLOCKED_PREFIX) or req.method not in ("GET", "POST", "PUT"):
            s, fresh = self.find(req, now)
            self.scorer.before(s.w, req, now)
            self.scorer.after(s.w, req, Resp(404), now)
            return self.finish(page("Not found", status=404), fresh)
        s, fresh = self.find(req, now)
        s.last = now
        resp = yield from self.route(s, fresh or s, req, now)
        return self.finish(resp, fresh or (s if s.reissue else None))

    def finish(self, resp, fresh):
        if fresh:
            fresh.reissue = False
            resp.set_cookies["sid"] = self.cookie(fresh)
        return resp

    def route(self, s, me, req, now):
        """`s` is judged. `me` holds identity: they differ only when the request had no cookie."""
        self.check_honeytoken(s, req)
        self.scorer.before(s.w, req, now)
        self.judge(s, now)
        if s.state == "LOCKED":
            return page("Session closed", ["This session was closed for security reasons."], [("/recover", "Recover access")], status=403)
        if req.path == "/login" and req.method == "POST":
            resp = yield from self.login(s, me, req, now)
        else:
            resp = yield from self.forward(s, me, req, now)
        self.scorer.after(s.w, req, resp, self.clock())
        self.judge(s, self.clock())
        return resp

    def forward(self, s, me, req, now):
        """Production gets the real user. The decoy gets an alias, a path and a query, and never a write."""
        if s.state in MEMBER:
            return (yield "prod", Req(req.method, req.path, req.query, {}, req.body, {}, "", me.user, self.tag(s)))
        if req.method != "GET":
            return (yield from self.hold(s, me, req, now))
        t = self.tag(s)
        if len(self.tags) < 100_000:
            self.tags[t] = s
        alias = "c" + mac(self.key, "alias", me.user)[:12] if me.user else None
        return (yield "decoy", Req("GET", req.path, req.query, {}, {}, {}, "", alias, t))

    def hold(self, s, me, req, now):
        """Journal a write instead of running it. The answer is the one production would give."""
        if me.user is None:
            return js(*LOGIN_FIRST)
        ans = check_write(req.method, req.path, req.body)
        if ans.status == 202 and len(s.journal) < self.p.journal_max:
            field, version = REPLAYABLE.get((req.method, req.path)), None
            if field:
                r = yield "prod", Req("RPC", "/internal/version", body={"user": me.user, "resource": field})
                version = json.loads(r.body)["result"] if r.status == 200 else None
            s.journal.append({"method": req.method, "path": req.path, "body": dict(req.body), "version": version, "t": now, "user": me.user})
        return ans

    def login(self, s, me, req, now):
        """The gateway checks passwords with the real auth service. No other component sees them."""
        user, pw = str(req.body.get("user", "")), str(req.body.get("password", ""))
        if self.login_blocked(user, s.group, now):
            return page("Log in", ["Too many attempts, try again later"], [("/login", "Log in")], status=429)
        r = yield "prod", Req("RPC", "/auth/check", body={"user": user, "password": pw})
        ok = '"result": true' in r.body
        now = self.clock()
        known = ok and untoken(self.key, "dev", req.cookies.get("dev")) == user
        self.scorer.login(s.w, user, ok, known, now)
        if not ok:
            for k, _ in self.login_keys(user, s.group):
                self.fails.setdefault(k, deque()).append(now)
            return page("Log in", ["Wrong user or password"], [("/login", "Log in")], status=401)
        me.user, me.login_t, me.known_device = user, now, known
        me.epoch += 1                       # a new cookie on login stops session fixation
        me.reissue = True
        return page("Logged in", [], [("/account", "Account"), ("/items", "Items")])

    # Decisions ------------------------------------------------------------------------------------------------
    def judge(self, s, now):
        if s.state not in MEMBER:
            return
        sig = self.scorer.signals(s.w, now, self.prior(s, now))
        score = self.scorer.score(sig)
        if score >= self.p.divert_threshold:
            self.divert(s, now, score, sig)
        elif s.state == "NEW":
            s.state = "PASSED"

    def divert(self, s, now, score, sig):
        s.state, s.diverted_t = "DIVERTED", now
        s.diverts += 1
        self.raise_suspicion(s, now)
        ev = DivertEvent(s.id, now, score, sig, self.history.get(s.user, 0), s.known_device, s.user is not None, s.group)
        self.ledger.append("divert", now, **{k: v for k, v in ev.to_dict().items() if k != "t"})
