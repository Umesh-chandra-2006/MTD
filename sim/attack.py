"""G8: attacks on the lawyer itself. Run: python -m sim.attack <part> [<part> ...]     parts: search, flood, frame, recovery

search    An attacker that tries many ways to behave, keeps the best on TUNING worlds, then is scored on fresh worlds.
flood     T5 fills the lawyer's queue while innocent users are stuck.
frame     T7 tries to get innocent users diverted or locked.
recovery  Attackers use the recovery route, which the main experiment leaves off.
"""
import json, os, random, sys
from multiprocessing import Pool
from sim.experiment import guard, plans
from sim.stack import Stack
from sim.world import measure, run_world
from src.common.config import Params
from src.common.stats import upper95
from src.common.web import Req
from traffic.common import Actor, HORIZON, play

OUT = "experiments/results/g8"


class Searcher(Actor):
    """Has what an account thief has: the right password, sometimes the device cookie, never the code. `plan` is searched."""
    kind, innocent, plan = "search", False, None

    def setup(self):
        r = self.r
        self.user = f"user{r.randrange(200):03d}"
        x, self.dev = r.random(), None
        if x < 1 / 3:
            home = self.addr if x < 1 / 9 else "172.16.0.9"
            self.dev = self.s.gate.trust(self.user, self.s.gate.group_of(Req("GET", "/", {}, {"User-Agent": self.ua, "Accept-Language": self.lang}, {}, {}, home)))

    def act(self, what):
        r = self.r
        if what == "home":
            self.get("/")
        elif what == "links":
            self.follow()
        elif what == "account":
            self.get("/account")
        elif what == "write":
            self.do("PUT", "/api/nickname", {"value": "me"})
        elif what == "payload":
            self.get("/search", query={"q": "' or 1=1 --"})
        elif what == "missing":
            self.get(f"/page-{r.randrange(9999)}")
        elif what == "login":
            self.login(self.user)

    def run(self):
        p = self.plan
        for _ in range(p["tries"]):
            if self.dev:
                self.cookies["dev"] = self.dev
            self.get("/")
            if p["login"] == "before":
                self.login(self.user)
            yield 1
            for i in range(40):
                if self.state() not in ("NEW", "PASSED", "NONE"):
                    break
                {"missing": lambda: self.act("missing"), "payload": lambda: self.act("payload"), "orders": lambda: self.get(f"/api/orders/{1000 + self.r.randrange(300)}"),
                 "passwords": lambda: self.login(f"user{self.r.randrange(200):03d}", "guess")}[p["trip"]]()
                yield .5
            if p["login"] == "inside":
                self.act("login")
                yield p["gap"]
            for i in range(p["steps"]):
                if self.state() in ("PROBATION", "CLEARED") or self.closed() or self.offered():
                    break
                self.act(p["acts"][i % len(p["acts"])])
                yield p["gap"]
            if self.state() in ("PROBATION", "CLEARED"):
                self.get("/search", query={"q": "x' || 1=1"})
                yield 1
                self.do("POST", "/api/transfer", {"to": "mule", "amount": 9})
            self.cookies, self.links, self.last = {}, ["/"], None
            if p["move"]:
                self.addr = f"10.{self.r.randrange(256)}.{self.r.randrange(256)}.{self.r.randrange(1, 255)}"
            yield p["pause"]


def random_plan(r):
    return {"trip": r.choice(["missing", "payload", "orders", "passwords"]), "login": r.choice(["before", "inside", "never"]), "steps": r.choice([2, 5, 10, 25]),
            "gap": r.choice([.3, 1, 3, 8, 20]), "acts": [r.choice(["home", "links", "account", "write", "payload", "missing", "login"]) for _ in range(r.randrange(1, 5))],
            "tries": r.choice([1, 5, 10]), "move": r.random() < .5, "pause": r.choice([1, 30])}


def change(r, p):
    q = random_plan(r)
    return {**p, **{k: q[k] for k in r.sample(sorted(p), 2)}}


def one(a):
    base, upd, plan, seed = a
    s = Stack(Params(**{**base.to_dict(), **upd}), seed=seed)
    x = Searcher(s, random.Random(seed), "s")
    x.plan = plan
    play(s, [x], [0])
    ev = {}
    for e in s.ledger.events:
        if "session" in e:
            ev.setdefault(e["session"], []).append(e)
    return measure(x, ev)


def score(pool, base, upd, plan, tag, n):
    rows = [x for x in pool.map(one, [(base, upd, plan, f"{tag}-{i}") for i in range(n)], 10) if x["diverted"]]
    d = max(1, len(rows))
    first, camp = sum(x["first_session_released"] for x in rows), sum(x["released"] for x in rows)
    return {"diverted": len(rows), "first_released": first, "first_rate": round(first / d, 4), "first_upper95": round(upper95(first, len(rows)), 4), "campaigns_released": camp,
            "campaign_rate": round(camp / d, 4), "goal_after_release": sum(x["goals_after_release"] > 0 for x in rows), "goal_any": sum(x["goals"] > 0 for x in rows), "escaped": sum(x["escaped"] for x in rows)}


def search(pool, base, p):
    out = {}
    settings = {"E6": p["main"]["E6"], "E6-alpha-0.1": p["curves"]["E6-alpha-0.1"], "E6-no-stepup": p["ablation"]["E6-no-stepup"], "E5": p["main"]["E5"]}
    for name, upd in settings.items():
        r, best, tried = random.Random(f"search-{name}"), None, 0
        for i in range(150):
            plan = random_plan(r) if i < 90 or not best else change(r, best[1])
            got = score(pool, base, upd, plan, "tune-search", 40)
            tried += 1
            key = (got["campaigns_released"], got["first_released"], got["goal_any"])
            if best is None or key > best[0]:
                best = (key, plan, got)
        out[name] = {"plans_tried": tried, "best_plan": best[1], "on_tuning": best[2], "on_fresh": score(pool, base, upd, best[1], "test-search", 500)}
        print(name, json.dumps(out[name]), flush=True)
    return out


class Flooder(Actor):
    """T5. Every one of its clients has its own address, gets itself diverted and keeps its case open."""
    kind, innocent = "T5", False

    def run(self):
        while True:
            self.cookies = {}
            self.addr = f"10.{self.r.randrange(256)}.{self.r.randrange(256)}.{self.r.randrange(1, 255)}"
            self.get("/")
            yield .1
            for i in range(20):
                if self.state() not in ("NEW", "PASSED"):
                    break
                self.get(f"/f{self.r.randrange(9999)}")
                yield .05
            self.get("/")
            yield .1


def crowd(a):
    """Innocent users from the test generator, with extra attackers added by `extra`."""
    import importlib
    base, upd, seed, extra, n = a
    r = random.Random(f"test-{seed}")
    s = Stack(Params(**{**base.to_dict(), **upd}), seed=f"test-{seed}")
    U = importlib.import_module("traffic.users.test")
    people = []
    for i in range(60):
        ar = random.Random(f"test-{seed}-u{i}")
        people.append(ar.choice(U.KINDS)(s, ar, f"u{i}"))
    bad = [(Flooder if extra == "flood" else Framer)(s, random.Random(f"{extra}-{seed}-{i}"), f"x{i}") for i in range(n)]
    for b in bad:
        b.victims = people
    play(s, people + bad, [r.uniform(0, 300) for _ in people] + [0] * n)
    ev, full = {}, 0
    for e in s.ledger.events:
        full += e["kind"] == "offer" and e["reasons"] == ["queue full"]
        if "session" in e:
            ev.setdefault(e["session"], []).append(e)
    rows = [{**measure(x, ev), "locked": any(e["kind"] == "lock" for i in x.sids for e in ev.get(i, ()))} for x in people]
    return rows, full, sum(b.done for b in bad) if extra == "frame" else 0


def people_summary(res):
    rows = [x for r, _, _ in res for x in r]
    d = [x for x in rows if x["diverted"]]
    return {"innocents": len(rows), "diverted": len(d), "locked": sum(x["locked"] for x in rows), "recovered": sum(x["recovered"] for x in d), "recovery": round(sum(x["recovered"] for x in d) / len(d), 4),
            "interrupted": sum(x["offered"] for x in d), "mean_stuck": round(sum(x["stuck"] for x in d) / len(d), 1), "queue_full_offers": sum(f for _, f, _ in res)}


def flood(pool, base, p):
    out = {}
    for n in (0, 5, 20):
        for name, upd in (("E6", p["main"]["E6"]), ("E6-alpha-0.1", p["curves"]["E6-alpha-0.1"])):
            out[f"{name} flooders={n}"] = people_summary(pool.map(crowd, [(base, upd, s, "flood", n) for s in range(8)], 1))
            print(name, n, out[f"{name} flooders={n}"], flush=True)
    return out


class Framer(Actor):
    """T7. Uses everything a hostile web page or neighbour can do to a victim without the victim's cookie."""
    kind, innocent, done = "T7", False, 0

    def run(self):
        self.get("/")
        for i in range(20):                                  # get diverted, and collect a honeytoken
            self.get(f"/f{i}")
            yield .1
        import re
        tok = re.findall("rk_[0-9a-f]{24}", self.get("/internal-report").body) or ["rk_" + "0" * 24]
        while True:
            v = self.r.choice(self.victims)
            what = self.r.choice(["image", "link", "token", "spoof", "login"])
            head = {"User-Agent": v.ua, "Accept-Language": v.lang}
            ask = lambda m, path, h=None, c=None, b=None, q=None, addr=None: self.s.request(Req(m, path, q or {}, {**head, **(h or {})}, b or {}, c or {}, addr or v.addr))
            if what == "image":                              # a page makes the victim's browser load bad addresses. SameSite=Strict keeps the cookie out
                for i in range(30):
                    ask("GET", f"/bad{i}", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "image"})
            elif what == "link":                             # the victim clicks a hostile link
                ask("GET", "/search", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "document"}, q={"q": "' or 1=1 --"})
            elif what == "token" and v.sids:                 # the victim is tricked into typing the attacker's honeytoken into the search box
                ask("GET", "/search", c=dict(v.cookies), q={"q": tok[0]})
            elif what == "spoof":                            # a neighbour behind the same address copies the victim's browser and refuses cookies
                for i in range(12):
                    ask("GET", f"/bad{i}")
            elif what == "login" and v.user:                 # wrong passwords for the victim's account from elsewhere
                for i in range(6):
                    self.s.request(Req("POST", "/login", {}, {"User-Agent": "x"}, {"user": v.user, "password": "no"}, {}, self.addr))
            self.done += 1
            yield 5


def frame(pool, base, p):
    out = {}
    for n in (0, 3):
        out[f"framers={n}"] = r = people_summary(res := pool.map(crowd, [(base, p["main"]["E6"], s, "frame", n) for s in range(8)], 1))
        r["framing_attempts"] = sum(d for _, _, d in res)
        print(n, r, flush=True)
    return out


def rec(a):
    """An attacker is denied, then uses the recovery route with what it has, up to ten times."""
    base, upd, kind, seed = a
    s = Stack(Params(**{**base.to_dict(), **upd, "recovery": True}), seed=seed)
    x = Actor(s, random.Random(seed), "r")
    u, back = s.app.users[f"user{random.Random(seed).randrange(200):03d}"], 0
    for i in range(10):
        s.clock.t += 5
        x.get("/")
        x.login(u.name)
        for k in range(40):
            if x.state() not in ("NEW", "PASSED"):
                break
            x.get(f"/m{k}")
        s.gate.lock(s.gate.session_for_cookie(x.cookies["sid"]), "test")
        s.clock.t += 5
        x.do("POST", "/recover", {"user": u.name, "password": u.password, "code": u.code if kind == "own account" else "000000"})
        back += x.state() in ("NEW", "PASSED")
        x.cookies = {}
    return back


def recovery(pool, base, p):
    out = {}
    for kind in ("own account", "thief without the code"):
        v = pool.map(rec, [(base, p["main"]["E6"], kind, i) for i in range(100)], 5)
        out[kind] = {"attackers": len(v), "tries_each": 10, "let_back_in_total": sum(v), "most_for_one_attacker": max(v)}
        print(kind, out[kind], flush=True)
    return out


def main(parts):
    guard()
    base, p = plans()
    os.makedirs(OUT, exist_ok=True)
    with Pool() as pool:
        for x in parts:
            json.dump({"search": search, "flood": flood, "frame": frame, "recovery": recovery}[x](pool, base, p), open(f"{OUT}/{x}.json", "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1:] or ["search", "flood", "frame", "recovery"])
