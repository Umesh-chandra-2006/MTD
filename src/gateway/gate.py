"""The clone gateway: decides pass, divert or lock for every request.

`handle` is a generator. It yields (target, request) when it needs an upstream answer and returns the final response.
The simulator answers the yields directly and the HTTP funnel answers them over the network, so both run this same code.
"""
import json, re, secrets
from html import unescape
from urllib.parse import urlencode
from collections import deque
from app.rules import check_write, js, LOGIN_FIRST, REPLAYABLE, SENSITIVE
from src.common.auth import mac, token, untoken
from src.common.schemas import DivertEvent, VerdictEvent
from src.common.web import Resp, Req, page
from src.scorer.scorer import Scorer, Window, has_payload

BLOCKED_PREFIX = ("/auth/", "/internal/", "/_", "/journal/")
TOKEN = re.compile(r"rk_([0-9a-f]{24})")
LINK = re.compile(r'<a ([^>]*)href="([^"]*)"')
MEMBER = ("NEW", "PASSED", "PROBATION", "CLEARED")


class Session:
    def __init__(self, sid, group, addr, t, keyless=False):
        self.id, self.group, self.addr, self.created, self.last = sid, group, addr, t, t
        self.keyless = keyless             # True: stands for requests that carry no cookie
        self.state, self.epoch, self.w = "NEW", 0, Window()
        self.user, self.login_t, self.known_device = None, None, False
        self.diverted_t, self.diverts = None, 0
        self.journal = []                  # writes held while diverted
        self.links, self.hidden = set(), set()      # what the pages we served offered
        self.case = None                   # evidence collected since diversion
        self.offer_t, self.tries = None, 0
        self.epoch_t, self.verified_t = t, None
        self.released_t, self.clean, self.returns, self.denied_t = None, 0, 0, None
        self.resubmit, self.notice = [], False
        self.set_dev = None
        self.reissue = False               # send a new cookie with the next response


class Gate:
    def __init__(self, params, key, ledger, clock, ids=None):
        self.p, self.key, self.ledger, self.clock = params, key, ledger, clock
        self.new_id = ids or (lambda: secrets.token_hex(12))
        self.scorer = Scorer(params)
        self.sessions, self.keyless = {}, {}
        self.suspect = {}                  # group or account -> time until which suspicion is raised
        self.fails = {}                    # login failures: key -> times
        self.trusted = {}                  # account -> client groups that once passed a step-up there
        self.releases = {}                 # account or group -> times of release
        self.tags = {}                     # honeytoken tag -> session
        self.history = {}                  # account -> sessions that ended or were cleared without trouble

    # Identity -------------------------------------------------------------------------------------------------
    def group_of(self, req):
        """Address plus client fingerprint. Never the address alone (T6)."""
        return mac(self.key, "group", req.addr, req.header("User-Agent"), req.header("Accept-Language"))[:16]

    def cookie(self, s):
        return token(self.key, "sid", f"{s.id}.{s.epoch}")

    def new_cookie(self, s):
        """Every earlier cookie of this session stops working."""
        s.epoch, s.epoch_t, s.reissue = s.epoch + 1, self.clock(), True

    def lookup(self, c):
        """Returns (session, is_current)."""
        sid, _, epoch = (untoken(self.key, "sid", c) or "").rpartition(".")
        s = self.sessions.get(sid)
        return s, bool(s) and str(s.epoch) == epoch

    def session_for_cookie(self, c):
        s, current = self.lookup(c)
        return s if current else None

    def trust(self, user, group):
        """Marks a device as belonging to an account. Only a passed step-up leads here."""
        self.trusted.setdefault(user, set()).add(group)
        return token(self.key, "dev", user)

    def is_known(self, user, group, req):
        """A stolen device cookie alone is not enough: the client must also look like one seen before."""
        return untoken(self.key, "dev", req.cookies.get("dev")) == user and group in self.trusted.get(user, ())

    def find(self, req, now):
        """Returns (session that this request is judged as, new cookie session or None)."""
        s = self.session_for_cookie(req.cookies.get("sid"))
        if s:
            return s, None
        g = self.group_of(req)
        k = self.keyless.get(g)
        if k is None or (k.state != "NEW" and k.last < now - self.p.memory):
            k = self.keyless[g] = Session(f"keyless-{g}", g, req.addr, now, keyless=True)
        self.make_room()
        fresh = Session(self.new_id(), g, req.addr, now)
        self.sessions[fresh.id] = fresh
        return k, fresh

    def make_room(self):
        """Forget the longest idle ordinary sessions first, and diverted ones only if nothing else is left."""
        for d in (self.sessions, self.keyless):
            if len(d) >= self.p.sessions_max:
                old = sorted(d, key=lambda k: (d[k].state not in MEMBER, d[k].last))
                for k in old[:max(1, len(d) // 10)]:
                    self.tags.pop(self.tag(d[k]), None)
                    del d[k]
        for d in (self.fails, self.releases, self.suspect):
            if len(d) >= 4 * self.p.sessions_max:
                for k in list(d)[:len(d) // 10]:
                    del d[k]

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
        if s.keyless:                       # shared by every cookieless client that looks the same, so never shut out
            if s.state in MEMBER:
                s.state, s.diverted_t = "DIVERTED", self.clock()
        elif s.state != "LOCKED":
            s.state = "LOCKED"
            s.journal.clear()
            self.raise_suspicion(s, self.clock())
            self.ledger.append("lock", self.clock(), session=s.id, cause=cause)

    def tripwire(self, group):
        """B2. Called by the Tier B decoy, which nobody has a reason to contact."""
        for s in [*self.sessions.values(), *self.keyless.values()]:
            if s.group == group:
                self.lock(s, "tripwire")

    def tripwire_addr(self, addr):
        """B2 when only the network address is known. If several kinds of client share it, nobody is locked: all of them
        get raised suspicion instead."""
        now = self.clock()
        here = [s for s in [*self.sessions.values(), *self.keyless.values()] if s.addr == addr and now - s.last < self.p.memory]
        groups = {s.group for s in here}
        self.ledger.append("tripwire", now, addr_groups=len(groups))
        for s in here:
            self.lock(s, "tripwire") if len(groups) == 1 else self.raise_suspicion(s, now)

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

    def count_attempt(self, keys, now):
        """Counts an attempt before asking, so parallel guesses cannot slip under the limit. Returns a way to undo it."""
        for k in keys:
            self.fails.setdefault(k, deque()).append(now)

        def undo():
            for k in keys:
                if now in self.fails.get(k, ()):
                    self.fails[k].remove(now)
        return undo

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
        stale, current = self.lookup(req.cookies.get("sid"))
        if stale and not current and now - stale.epoch_t < 10:
            return Resp(409, "Please reload", "text/plain")     # a parallel request that crossed with a cookie change
        s, fresh = self.find(req, now)
        s.last, s.addr = now, req.addr
        me = fresh or s
        resp = yield from self.route(s, me, req, now)
        self.note_links(me, resp)
        if me.notice and resp.ctype == "text/html" and resp.status == 200:
            me.notice = False
            resp.body += "\n<p>Some changes were not saved. Please send these again: " + ", ".join(e["path"] for e in me.resubmit) + "</p>"
        return self.finish(resp, me if fresh or me.reissue else None)

    def finish(self, resp, fresh):
        if fresh:
            fresh.reissue = False
            if fresh.set_dev:
                resp.set_cookies["dev"], fresh.set_dev = fresh.set_dev, None
            resp.set_cookies["sid"] = self.cookie(fresh)
        return resp

    def route(self, s, me, req, now):
        """`s` is judged. `me` holds identity: they differ only when the request had no cookie."""
        self.check_honeytoken(s, req)
        self.scorer.before(s.w, req, now)
        self.judge(s, now)
        if s.state == "DENIED" and now >= s.denied_t + self.p.denied_ttl:
            self.restart(s)
        if s.state in ("DENIED", "LOCKED"):
            if req.path == "/recover" and req.method == "POST" and self.p.recovery:
                return (yield from self.recover(s, me, req, now))
            return CLOSED()
        if s.state == "DIVERTED" and not s.keyless and self.p.arm != "E2":
            early = yield from self.review(s, req, now)
            if early:
                return early
        post = req.method == "POST"
        if post and req.path == "/verify":
            resp = yield from self.verify(s, me, req, now)
        elif s.state == "PROBATION" and (limit := self.probation(s, req, now)):
            resp = limit
        elif post and req.path == "/login":
            resp = yield from self.login(s, me, req, now)
        else:
            resp = yield from self.forward(s, me, req, now)
        if s.state == "DIVERTED" and s.case:
            self.observe_after(s, req, resp)
        elif s.state == "PROBATION":
            self.progress(s, req, resp)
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
        undo = self.count_attempt([k for k, _ in self.login_keys(user, s.group)], now)
        r = yield "prod", Req("RPC", "/auth/check", body={"user": user, "password": pw})
        ok = '"result": true' in r.body
        now = self.clock()
        known = ok and self.is_known(user, s.group, req)
        self.scorer.login(s.w, user, ok, known, now)
        if s.case:
            s.case["accounts"].add(user)
            s.case["fails"] += not ok
        if ok:
            undo()
        else:
            return page("Log in", ["Wrong user or password"], [("/login", "Log in")], status=401)
        if user != me.user:
            me.verified_t = None                # a step-up belongs to one account
        me.user, me.login_t, me.known_device = user, now, known
        self.new_cookie(me)                 # stops session fixation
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
        ev = DivertEvent(s.id, now, score, sig, self.history.get(s.user, 0), s.known_device, s.user is not None, s.group)
        self.ledger.append("divert", now, **{k: v for k, v in ev.to_dict().items() if k != "t"})
        if s.state == "PROBATION":
            s.returns += 1
        s.diverts += 1
        self.raise_suspicion(s, now)
        s.state, s.diverted_t = "DIVERTED", now
        tool, s.w = s.w.tool, Window()              # from here on, only new facts count
        s.w.tool = tool
        s.case = {"task": 0, "odd": 0, "probe": 0, "bait": 0, "fails": 0, "accounts": {s.user} if s.user else set(), "stepup": "none"}
        s.offer_t, s.tries = None, 0
        if self.p.arm == "E1" or s.returns > 1:
            self.deny(s, now)

    def deny(self, s, now):
        s.state, s.denied_t, s.case = "DENIED", now, None
        s.journal.clear()

    def restart(self, s):
        """Denial expires. The session starts again, logged out and under raised suspicion."""
        now = self.clock()
        self.raise_suspicion(s, now)
        s.state, s.w, s.user, s.returns, s.case, s.verified_t, s.known_device = "NEW", Window(), None, 0, None, None, False
        self.new_cookie(s)

    def revoke(self, sid, cause):
        """Takes a release back."""
        s = self.sessions[sid]
        if s.state in ("PROBATION", "CLEARED"):
            self.ledger.append("revoke", self.clock(), session=sid, cause=cause)
            self.divert(s, self.clock(), 1.0, {})

    # Evidence -------------------------------------------------------------------------------------------------
    def note_links(self, s, resp):
        if resp.ctype == "text/html" and len(s.links) < 1000:
            for attrs, href in LINK.findall(resp.body):
                (s.hidden if "display:none" in attrs else s.links).add(unescape(href))

    def observe_before(self, s, req):
        url = req.path + ("?" + urlencode(req.query) if req.query else "")
        if url in s.hidden:
            s.case["bait"] += 1
        if has_payload(req):
            s.case["probe"] += 1
            return
        if sum(k == "req" and t > self.clock() - 10 for t, k, _ in s.w.q) > 20:
            s.case["odd"] += 1                      # faster than a person
        elif url in s.links or req.path in ("/", "/search", "/login", "/verify") or req.method != "GET":
            s.case["task"] += 1

    def observe_after(self, s, req, resp):
        url = req.path + ("?" + urlencode(req.query) if req.query else "")
        if resp.status == 403:
            s.case["probe"] += 1
        elif resp.status == 404 and url not in s.links and url not in s.hidden:
            s.case["odd"] += 1                      # a broken link that we served ourselves is not held against anyone

    def summary(self, s, now):
        c = s.case
        ident = "many" if len(c["accounts"]) > 1 else "fails" if c["fails"] >= 3 else "none" if not s.user else "known" if s.known_device else "new"
        sig = self.scorer.signals(s.w, now)
        return {"session": s.id, "group": s.group, "elapsed": now - s.diverted_t, "score": self.scorer.score(sig), "identity": ident,
                **{k: c[k] for k in ("task", "odd", "probe", "bait", "stepup")}}

    # Review of a diverted session -----------------------------------------------------------------------------
    def consult(self, s, now):
        case = self.summary(s, now)
        r = yield "lawyer", Req("RPC", "/decide", body={"case": case, "now": now})
        if r.status != 200:                         # no lawyer: stay diverted, and fall back to the step-up
            return ("offer" if case["elapsed"] >= self.p.ceiling and self.p.stepup and case["stepup"] == "none" else "watch"), ["lawyer unavailable"], {}, case
        a = json.loads(r.body)
        return a["decision"], a["reasons"], a["llr"], case

    def review(self, s, req, now):
        """Runs before each request of a diverted session. Returns a response if the request ends here."""
        if s.offer_t is not None:
            if now > s.offer_t + self.p.stepup_limit:
                s.case["stepup"] = "fail"
            elif req.path == "/verify" and req.method == "POST":
                return None
            else:
                return OFFER()
        elif not (req.path == "/verify" and req.method == "POST"):
            self.observe_before(s, req)
        else:
            return None
        return (yield from self.settle(s, now))

    def settle(self, s, now):
        d, why, llr, case = yield from self.consult(s, now)
        if s.state != "DIVERTED" or d == "watch":   # another request of this session may have changed it meanwhile
            return None
        if d == "offer":
            if s.offer_t is None:
                s.offer_t = now
                self.ledger.append("offer", now, session=s.id, reasons=why, case=case)
            return OFFER()
        if d == "release" and not self.may_release(s, now):
            d, why = "deny", ["release limit reached"]
        ev = VerdictEvent(s.id, now, d, why, [case], llr, now - s.diverted_t)
        self.ledger.append("verdict", now, **{k: v for k, v in ev.to_dict().items() if k != "t"})
        if d == "deny":
            self.deny(s, now)
            return CLOSED()
        yield from self.release(s, now)
        return None

    def release_keys(self, s):
        return [(("group", s.group), self.p.release_max_group)] + ([(("acct", s.user), self.p.release_max)] if s.user else [])

    def may_release(self, s, now):
        for k, limit in self.release_keys(s):
            q = self.releases.get(k)
            while q and q[0] < now - self.p.release_window:
                q.popleft()
            if q and len(q) >= limit:
                return False
        return True

    def release(self, s, now):
        for k, _ in self.release_keys(s):
            self.releases.setdefault(k, deque()).append(now)
        s.state, s.released_t, s.clean, s.case, s.offer_t, s.w = "PROBATION", now, 0, None, None, Window()
        self.new_cookie(s)
        held, s.journal, s.resubmit = s.journal, [], []
        last = {(e["method"], e["path"]): i for i, e in enumerate(held) if (e["method"], e["path"]) in REPLAYABLE}
        for i, e in enumerate(held):
            if last.get((e["method"], e["path"]), i) != i:
                continue                            # the user edited the same field again later, so only the last edit counts
            if not (yield from self.replay(s, e, now)):
                s.resubmit.append(e)
        s.notice = bool(s.resubmit)

    def replay(self, s, e, now):
        q = Req(e["method"], e["path"], {}, {"If-Version": str(e["version"])}, e["body"], {}, "", s.user)
        k = (e["method"], e["path"])
        if k not in REPLAYABLE or e["version"] is None or e["user"] != s.user or has_payload(q):
            return False
        if k in SENSITIVE and not self.is_fresh(s, now):
            return False
        # The shop refuses the write if the record changed after it was journaled.
        r = yield "prod", q
        return r.status == 202

    # Step-up --------------------------------------------------------------------------------------------------
    def is_fresh(self, s, now):
        return s.verified_t is not None and now - s.verified_t <= self.p.fresh

    def strong_check(self, s, me, req, now):
        """One-time code, plus name and password unless already logged in. Full credentials win over whoever is logged in,
        which matters on a shared computer. Returns the account name or None."""
        full = bool(req.body.get("user") and req.body.get("password"))
        user = str(req.body["user"]) if full or me.user is None and req.body.get("user") else me.user or ""
        keys = ((("code", user, s.group), self.p.login_max_pair), (("code", user), self.p.login_max_account))
        for k, limit in keys:
            q = self.fails.get(k, ())
            if sum(t > now - self.p.login_window for t in q) >= limit:
                return None
        if full or me.user is None:
            if self.login_blocked(user, s.group, now):
                return None
            undo = self.count_attempt([k for k, _ in self.login_keys(user, s.group)], now)
            r = yield "prod", Req("RPC", "/auth/check", body={"user": user, "password": str(req.body.get("password", ""))})
            if '"result": true' not in r.body:
                self.scorer.login(s.w, user, False, False, now)
                return None
            undo()
        undo = self.count_attempt([k for k, _ in keys], now)
        r = yield "prod", Req("RPC", "/auth/code", body={"user": user, "code": str(req.body.get("code", ""))})
        if '"result": true' in r.body:
            undo()
            return user
        return None

    def verify(self, s, me, req, now):
        if s.keyless and s.state == "DIVERTED":
            return OFFER()
        user = yield from self.strong_check(s, me, req, now)
        if user:
            me.user, me.verified_t, me.known_device = user, now, True
            me.set_dev = self.trust(user, s.group)
            self.new_cookie(me)
        if s.state == "DIVERTED" and s.case:
            s.tries += 1
            if user:
                s.case["stepup"] = "pass"
                s.case["accounts"].add(user)
            elif s.tries >= self.p.stepup_tries:
                s.case["stepup"] = "fail"
            else:
                return OFFER()
            early = yield from self.settle(s, now)
            if early:
                return early
        return page("Confirmed", ["Thank you"], [("/", "Home"), ("/items", "Items"), ("/account", "Account")]) if user else OFFER()

    def recover(self, s, me, req, now):
        """The way back for a locked or denied session. It needs password and code, and counts as a release."""
        me.user = None
        user = yield from self.strong_check(s, me, req, now)
        if not user:
            return OFFER()
        s.user = user
        if not self.may_release(s, now):
            return CLOSED()
        for k, _ in self.release_keys(s):
            self.releases.setdefault(k, deque()).append(now)
        self.ledger.append("recover", now, session=s.id)
        self.restart(s)
        return page("Welcome back", ["Please log in again"], [("/login", "Log in"), ("/", "Home")])

    # Probation ------------------------------------------------------------------------------------------------
    def probation(self, s, req, now):
        if sum(k == "req" and t > now - 10 for t, k, _ in s.w.q) > self.p.probation_rate:
            return Resp(429, "Too many requests", "text/plain")
        if (req.method, req.path) in SENSITIVE and not self.is_fresh(s, now):
            return OFFER()
        return None

    def progress(self, s, req, resp):
        s.clean = 0 if has_payload(req) else s.clean + (resp.status < 400)
        now = self.clock()
        if s.clean >= self.p.probation_n and now - s.released_t >= self.p.probation_t:
            s.state = "CLEARED"
            if s.user:
                self.history[s.user] = self.history.get(s.user, 0) + 1
            self.ledger.append("cleared", now, session=s.id)


def OFFER():
    return page("Confirm it is you", ["Enter your one-time code. If you are not logged in, also enter user and password."], [("/verify", "Confirm")], status=401)


def CLOSED():
    return page("Session closed", ["This session was closed for security reasons."], [("/recover", "Recover access")], status=403)
