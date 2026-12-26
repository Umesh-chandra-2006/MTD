"""G2: diversion gives no obvious error; no real password or data in the decoy."""
import json, re
from helpers import Browser, new_stack as _stack
from src.common.web import to_dict


def new_stack(params_update=None):
    """No lawyer here (arm E2), so sessions stay in the decoy while we inspect it."""
    return _stack(params_update={"arm": "E2", **(params_update or {})})


BAD = [f"/missing{i}" for i in range(12)]


def diverted(s, user=None, **k):
    b = Browser(s, **k)
    b.get("/")
    if user:
        b.login(user, dt=5)
    for p in BAD:
        b.get(p, dt=0.3)
    assert b.session().state == "DIVERTED"
    return b


def decoy_traffic(s):
    return [q for t, q in s.targets if t == "decoy"]


def test_public_pages_look_the_same_in_the_decoy():
    s = new_stack()
    n, d = Browser(s, addr="10.0.0.2"), diverted(s)
    n.get("/")
    for p in ("/", "/items", "/items/3", "/help", "/search", "/login", "/nothing", "/items?x"):
        a, b = n.get(p, dt=1), d.get(p, dt=1)
        strip = lambda t: re.sub(r"/archive/\w+", "/archive/X", t)
        assert s.last_target == "decoy"
        assert (a.status, a.ctype, a.headers, strip(a.body)) == (b.status, b.ctype, b.headers, strip(b.body)), p


def test_diversion_gives_no_error_and_logged_in_user_stays_logged_in():
    s = new_stack()
    u = "user001"
    d = diverted(s, u)
    for p in ("/", "/items", "/account", "/api/orders"):
        assert d.get(p, dt=1).status == 200
    assert s.last_target == "decoy"
    order = re.search(r"/api/orders/\d+", d.get("/api/orders").body).group()
    assert d.get(order).status == 200


def test_no_real_data_reaches_or_leaves_the_decoy():
    s = new_stack()
    u = s.app.users["user001"]
    d = diverted(s, u.name)
    d.login(u.name)
    d.do("PUT", "/api/address", {"value": "77 Private Road"})
    body = d.get("/account").body + d.get("/api/orders").body
    sent = json.dumps([to_dict(q) for q in decoy_traffic(s)])
    for secret in (u.password, u.name, u.address, u.code, "77 Private Road", s.app.secret, "10.0.0.1"):
        assert secret not in sent, secret
        assert secret not in body, secret
    real = {x.address for x in s.app.users.values()}
    fake = {x.address for x in s.decoy.users.values()}
    assert fake and not real & fake


def test_no_password_in_the_ledger():
    s = new_stack()
    u = s.app.users["user002"]
    d = diverted(s, u.name)
    d.login(u.name)
    d.login(u.name, password="wrong-guess-1")
    log = json.dumps(s.ledger.events)
    assert u.password not in log and "wrong-guess-1" not in log


def test_login_in_the_decoy_gives_the_true_yes_or_no_and_is_limited():
    s = new_stack()
    u = s.app.users["user003"]
    d = diverted(s)
    assert d.login(u.name, password="no").status == 401
    assert d.login(u.name).status == 200
    st = [d.login("user004", password=f"x{i}", dt=1).status for i in range(8)]
    assert st[:5] == [401] * 5 and st[-1] == 429
    assert d.login("user004", dt=1).status == 429          # even the right password is refused now


def test_login_limits_are_the_same_in_production():
    s = new_stack(params_update={"divert_threshold": 9.0})
    b = Browser(s)
    b.get("/")
    st = [b.login("user004", password=f"x{i}", dt=1).status for i in range(8)]
    assert st[:5] == [401] * 5 and st[-1] == 429


def test_a_stranger_cannot_lock_an_owner_out_of_login():
    """T7: the limit is per account and client group, with a higher limit per account overall."""
    s = new_stack()
    b = Browser(s, addr="9.9.9.9")
    b.get("/")
    for i in range(8):
        b.login("user005", password="x", dt=1)
    assert Browser(s, addr="10.0.0.5").login("user005").status == 200


def test_writes_are_journaled_not_executed_and_wording_matches_production():
    s = new_stack()
    u = s.app.users["user006"]
    n = Browser(s, addr="10.0.0.2")
    n.get("/")
    n.login("user007")
    d = diverted(s, u.name)
    before = (u.address, u.nickname, len(u.orders), len(s.app.transfers))
    for m, p, b in (("POST", "/api/orders", {"item": 3}), ("PUT", "/api/nickname", {"value": "zed"}),
                    ("PUT", "/api/nickname", {"value": ""}), ("POST", "/api/orders", {"item": "x"}), ("POST", "/api/none", {})):
        a, r = n.do(m, p, b, dt=1), d.do(m, p, b, dt=1)
        assert (a.status, a.body) == (r.status, r.body), p
    assert (u.address, u.nickname, len(u.orders), len(s.app.transfers)) == before
    j = d.session().journal
    assert [e["path"] for e in j] == ["/api/orders", "/api/nickname"]
    assert j[1]["version"] == 1


def test_write_without_login_is_refused_the_same_way():
    s = new_stack()
    n = Browser(s, addr="10.0.0.2")
    n.get("/")
    a, b = n.do("POST", "/api/orders", {"item": 1}), diverted(s).do("POST", "/api/orders", {"item": 1})
    assert (a.status, a.body) == (b.status, b.body) == (401, b.body)


def test_journal_is_capped():
    s = new_stack()
    d = diverted(s, "user008")
    for i in range(200):
        d.do("PUT", "/api/nickname", {"value": f"n{i}"}, dt=.5)
    assert len(d.session().journal) <= s.params.journal_max


def test_honeytoken_locks_its_own_session_only():
    s = new_stack()
    a = diverted(s, addr="10.0.0.8", ua="bad")
    tok = re.search(r"rk_[0-9a-f]{24}", a.get("/internal-report").body).group()
    v = Browser(s)
    v.get("/")
    v.get("/items", query={"key": tok}, dt=1)               # victim tricked into using someone else's token
    assert v.session().state == "PASSED"
    assert a.session().state == "LOCKED"                    # the session it was given to is locked
    r = a.get("/", dt=1)
    assert r.status == 403 and "/recover" in r.body


def test_attacker_goals_in_the_decoy_return_no_production_secret():
    s = new_stack()
    d = diverted(s, ua="bad")
    for p, q in (("/search", {"q": "' or 1=1 --"}), ("/files", {"name": "../x"}), ("/internal-report", {})):
        r = d.get(p, query=q)
        assert r.status == 200 and s.app.secret not in r.body and "rk_" in r.body


def test_tripwire_locks_the_source_session():
    s = new_stack()
    a, b = Browser(s, ua="bad"), Browser(s)
    a.get("/"), b.get("/")
    s.gate.tripwire(a.session().group)
    assert a.session().state == "LOCKED" and b.session().state != "LOCKED"


def test_page_source_is_identical_before_and_after_diversion():
    s = new_stack()
    b = Browser(s)
    b.get("/")
    first = b.get("/", dt=1).body
    assert s.last_target == "prod"
    for p in BAD:
        b.get(p, dt=.3)
    assert b.get("/").body == first and s.last_target == "decoy"


def test_honeytoken_cannot_be_worked_out_from_the_hidden_link():
    s = new_stack()
    d = diverted(s)
    link = re.search(r"/archive/(\w+)", d.get("/").body).group(1)
    assert link not in d.get("/internal-report").body


def test_tripwire_by_address_locks_only_when_the_source_is_clear():
    """Tier B sees a network address, not a session. Behind a shared address it must not lock everyone (T6)."""
    s = new_stack()
    a, b, c = Browser(s, addr="10.0.0.3", ua="x"), Browser(s, addr="10.0.0.4", ua="y"), Browser(s, addr="10.0.0.4", ua="z")
    for x in (a, b, c):
        x.get("/")
        x.get("/", dt=1)
    s.gate.tripwire_addr("10.0.0.3"), s.gate.tripwire_addr("10.0.0.4"), s.gate.tripwire_addr("1.2.3.4")
    assert a.session().state == "LOCKED"
    assert b.session().state != "LOCKED" and c.session().state != "LOCKED"
    assert s.gate.prior(b.session(), s.clock()) > 0
