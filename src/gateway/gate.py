"""The clone gateway: decides pass, divert or lock for every request.

`handle` is a generator. It yields (target, request) when it needs an upstream answer and returns the final response.
The simulator answers the yields directly and the HTTP funnel answers them over the network, so both run this same code.
"""
import secrets
from src.common.auth import mac, token, untoken
from src.common.schemas import DivertEvent
from src.common.web import Resp, Req, page
from src.scorer.scorer import Scorer, Window

BLOCKED_PREFIX = ("/auth/", "/internal/", "/_", "/journal/")
MEMBER = ("NEW", "PASSED", "PROBATION", "CLEARED")


class Session:
    def __init__(self, sid, group, addr, t, keyless=False):
        self.id, self.group, self.addr, self.created, self.last = sid, group, addr, t, t
        self.keyless = keyless             # True: stands for requests that carry no cookie
        self.state, self.epoch, self.w = "NEW", 0, Window()
        self.user, self.login_t, self.known_device = None, None, False
        self.diverted_t, self.diverts = None, 0
        self.reissue = False               # send a new cookie with the next response


class Gate:
    def __init__(self, params, key, ledger, clock, ids=None):
        self.p, self.key, self.ledger, self.clock = params, key, ledger, clock
        self.new_id = ids or (lambda: secrets.token_hex(12))
        self.scorer = Scorer(params)
        self.sessions, self.keyless = {}, {}
        self.suspect = {}                  # group or account -> time until which suspicion is raised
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
        self.scorer.before(s.w, req, now)
        self.judge(s, now)
        if req.path == "/login" and req.method == "POST":
            resp = yield from self.login(s, me, req, now)
        else:
            resp = yield from self.forward(s, me, req, now)
        self.scorer.after(s.w, req, resp, self.clock())
        self.judge(s, self.clock())
        return resp

    def forward(self, s, me, req, now):
        target = "prod" if s.state in MEMBER else "decoy"
        up = Req(req.method, req.path, req.query, {}, req.body, {}, "", me.user)
        return (yield target, up)

    def login(self, s, me, req, now):
        """The gateway checks passwords with the real auth service. No other component sees them."""
        user, pw = str(req.body.get("user", "")), str(req.body.get("password", ""))
        r = yield "prod", Req("RPC", "/auth/check", body={"user": user, "password": pw})
        ok = '"result": true' in r.body
        now = self.clock()
        known = ok and untoken(self.key, "dev", req.cookies.get("dev")) == user
        self.scorer.login(s.w, user, ok, known, now)
        if not ok:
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
