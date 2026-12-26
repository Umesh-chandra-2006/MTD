"""The demo app being protected: a small shop with login, a data API and state-changing actions.

It contains two deliberate weaknesses (search injection, file path traversal) and one unlinked page, so that an
attacker has real goals to reach. They only return marker strings.
"""
import random
from src.common.web import Req, Resp, page
from src.scorer.scorer import PAYLOAD
import json

CATALOG = [(i, f"{a} {b}") for i, (a, b) in enumerate(
    [(a, b) for a in ("Oak", "Steel", "Linen", "Glass", "Cork") for b in ("table", "lamp", "chair", "shelf", "bowl", "rug", "mirror", "clock")], 1)]
PER_PAGE = 8


class User:
    def __init__(self, name, r: random.Random):
        self.name = name
        self.password = f"pw-{r.getrandbits(48):x}"
        self.code = f"{r.randrange(10**6):06d}"        # stands in for a one-time code
        self.address = f"{r.randrange(1, 200)} {r.choice(['Hill', 'Lake', 'Mill', 'Park'])} Street"
        self.nickname = name
        self.balance = r.randrange(50, 900)
        self.versions = {"address": 1, "nickname": 1}
        self.orders = []


def js(obj, status=200):
    return Resp(status, json.dumps(obj), "application/json")


class Shop:
    secret = "PROD-SECRET-7f3a"

    def __init__(self, seed=1, users=200):
        r = random.Random(f"shop-{seed}")
        self.users = {}
        self.orders = {}
        for i in range(users):
            u = User(f"user{i:03d}", r)
            self.users[u.name] = u
            for _ in range(r.randrange(1, 4)):
                self._order(u, r.randrange(1, len(CATALOG) + 1))
        self.transfers = []

    def _order(self, u, item):
        oid = 1000 + len(self.orders)
        self.orders[oid] = (u.name, item)
        u.orders.append(oid)
        return oid

    # Internal calls. The funnel is the only caller, and it signs them.
    def auth_check(self, user, password):
        u = self.users.get(user)
        return bool(u and u.password == password)

    def code_check(self, user, code):
        u = self.users.get(user)
        return bool(u and u.code == code)

    def version(self, user, resource):
        u = self.users.get(user)
        return u.versions.get(resource) if u else None

    def handle(self, q: Req) -> Resp:
        p, m = q.path, q.method
        if m == "RPC":
            fn = {"/auth/check": self.auth_check, "/auth/code": self.code_check, "/internal/version": self.version}[p]
            return js({"result": fn(**q.body)})
        if m == "GET":
            return self.get(q)
        if q.user is None:
            return js({"error": "login required"}, 401)
        u = self.account(q.user)
        if m == "POST" and p == "/api/orders":
            try:
                item = int(q.body.get("item", 0))
            except (TypeError, ValueError):
                item = 0
            if not 1 <= item <= len(CATALOG):
                return js({"error": "no such item"}, 400)
            return js({"order": self._order(u, item)}, 201)
        if m == "PUT" and p in ("/api/address", "/api/nickname"):
            f, v = p.rsplit("/", 1)[1], str(q.body.get("value", ""))
            if not 1 <= len(v) <= 80:
                return js({"error": "bad value"}, 400)
            setattr(u, f, v)
            u.versions[f] += 1
            return js({"saved": True, "version": u.versions[f]})
        if m == "POST" and p == "/api/transfer":
            self.transfers.append((u.name, str(q.body.get("to")), q.body.get("amount")))
            return js({"sent": True}, 201)
        return js({"error": "not found"}, 404)

    def account(self, name):
        return self.users[name]

    def hidden(self, q):
        return ()

    def get(self, q):
        p = q.path
        if p == "/":
            return page("Shop", ["Welcome"], [("/items", "Items"), ("/search", "Search"), ("/login", "Log in"), ("/account", "Account"),
                                              ("/help", "Help")], self.hidden(q))
        if p == "/help":
            return page("Help", ["Call us any time"], [("/", "Home"), ("/old-returns", "Returns policy")])      # one real broken link
        if p == "/login":
            return page("Log in", ["POST user and password"], [("/", "Home")])
        if p == "/items":
            try:
                n = max(1, int(q.query.get("page", 1)))
            except ValueError:
                n = 1
            part = CATALOG[(n - 1) * PER_PAGE:n * PER_PAGE]
            nxt = [(f"/items?page={n + 1}", "Next")] if n * PER_PAGE < len(CATALOG) else []
            return page("Items", [], [(f"/items/{i}", t) for i, t in part] + nxt + [("/", "Home")], self.hidden(q))
        if p.startswith("/items/") and p[7:].isdigit() and 1 <= int(p[7:]) <= len(CATALOG):
            return page(CATALOG[int(p[7:]) - 1][1], ["In stock"], [("/items", "Items"), ("/account", "Account")])
        if p == "/search":
            t = str(q.query.get("q", ""))
            if PAYLOAD.search(t):
                return page("Search", [self.secret])
            hits = [(f"/items/{i}", n) for i, n in CATALOG if t and t.lower() in n.lower()]
            return page("Search", [f"{len(hits)} results"], hits + [("/", "Home")])
        if p == "/files":
            if ".." in str(q.query.get("name", "")):
                return page("File", [self.secret])
            return page("File", ["terms and conditions"], [("/", "Home")])
        if p == "/internal-report":
            return page("Report", [self.secret])
        if p in ("/account", "/api/orders") or p.startswith("/api/orders/"):
            if q.user is None:
                return page("Please log in", [], [("/login", "Log in")], status=401)
            u = self.account(q.user)
            if p == "/account":
                return page("Account", [u.nickname, u.address, f"Balance {u.balance}"],
                            [("/api/orders", "Orders"), ("/items", "Items"), ("/", "Home")], self.hidden(q))
            if p == "/api/orders":
                return page("Orders", [f"{len(u.orders)} orders"], [(f"/api/orders/{o}", f"Order {o}") for o in u.orders] + [("/account", "Account")])
            tail = p.rsplit("/", 1)[1]
            o = self.orders.get(int(tail)) if tail.isdigit() else None
            if o is None:
                return page("Not found", status=404)
            if o[0] != u.name:
                return page("Forbidden", status=403)
            return page(f"Order {tail}", [CATALOG[o[1] - 1][1]], [("/api/orders", "Orders")])
        return page("Not found", status=404)
