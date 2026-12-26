"""The demo app being protected: a small shop with login, a data API and state-changing actions.

It contains two deliberate weaknesses (search injection, file path traversal) and one unlinked page, so that an
attacker has real goals to reach. They only return marker strings.
"""
import random, re
from hashlib import sha256
from src.common.web import Req, Resp, page
from app.rules import js, check_write, REPLAYABLE, LOGIN_FIRST

# Wider than the scorer's pattern on purpose, so that some working exploits go unrecognised.
INJECTION = re.compile(r"'\s*(or\b|and\b|\|\||/\*|union)", re.I)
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


class Shop:
    secret = "rk_" + "7f3a" * 6          # same shape as the decoy's honeytokens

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
            return js(*LOGIN_FIRST)
        ans = check_write(m, p, q.body)
        if ans.status == 202:
            u = self.account(q.user)
            if p == "/api/orders":
                self._order(u, int(q.body["item"]))
            elif p == "/api/transfer":
                self.transfers.append((u.name, q.body["to"], q.body["amount"]))
            else:
                f = REPLAYABLE[m, p]
                want = q.headers.get("If-Version")
                if want is not None and int(want) != u.versions[f]:
                    return js({"error": "changed since"}, 409)
                setattr(u, f, q.body["value"])
                u.versions[f] += 1
        return ans

    def account(self, name):
        return self.users[name]

    def secret_for(self, q):
        return self.secret

    def hidden(self, q):
        """A link people cannot see. Production has one too, so its presence does not give the decoy away."""
        return ("/archive/" + sha256(q.tag.encode()).hexdigest()[:12],)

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
            if INJECTION.search(t):
                return page("Search", [self.secret_for(q)])
            hits = [(f"/items/{i}", n) for i, n in CATALOG if t and t.lower() in n.lower()]
            return page("Search", [f"{len(hits)} results"], hits + [("/", "Home")])
        if p == "/files":
            if ".." in str(q.query.get("name", "")):
                return page("File", [self.secret_for(q)])
            return page("File", ["terms and conditions"], [("/", "Home")])
        if p == "/internal-report":
            return page("Report", [self.secret_for(q)])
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
