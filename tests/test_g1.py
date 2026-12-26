"""G1: a scan is diverted with no special header; a normal user is not."""
import asyncio, json
import pytest
from aiohttp import ClientSession, CookieJar
from helpers import Browser, new_stack
from src.common.schemas import DivertEvent, SchemaError
from src.common.auth import sign, verify

SCAN = [f"/{p}{i}" for i in range(10) for p in ("admin", "wp-login", ".env", "backup", "phpmyadmin")]


def test_scan_without_special_header_is_diverted():
    s = new_stack()
    b = Browser(s, ua="scanner")
    for p in SCAN:
        b.get(p, dt=0.05)
    assert b.session().state == "DIVERTED"


def test_scan_that_ignores_cookies_is_diverted():
    s = new_stack()
    b = Browser(s, ua="scanner", keep_cookies=False)
    seen = [b.get(p, dt=0.05) and s.last_target for p in SCAN]
    assert seen[-1] == "decoy" and "prod" in seen[:5]


def test_normal_user_is_not_diverted():
    s = new_stack()
    u = next(iter(s.app.users))
    b = Browser(s)
    for p in ("/", "/items", "/items/3", "/help"):
        assert b.get(p, dt=3).status == 200
    assert b.login(u, dt=5).status == 200
    for p in ("/account", "/api/orders", "/items/5"):
        assert b.get(p, dt=3).status == 200
    assert b.session().state == "PASSED"


def test_profile_header_has_no_effect():
    """The June PoC trusted a client header (finding A1)."""
    s = new_stack()
    b = Browser(s, headers={"X-MTD-Profile": "attacker"})
    b.get("/", dt=1)
    assert b.session().state in ("NEW", "PASSED")
    a = Browser(s, addr="10.0.0.9", ua="scanner", headers={"X-MTD-Profile": "legitimate"})
    for p in SCAN:
        a.get(p, dt=0.05)
    assert a.session().state == "DIVERTED"


def test_exploit_request_never_reaches_production_after_threshold():
    s = new_stack()
    b = Browser(s)
    b.get("/")
    for _ in range(3):
        b.get("/search", dt=1, query={"q": "' OR 1=1 --"})
    assert s.last_target != "prod" and s.app.secret not in str(s.ledger.events)
    assert [t for t, q in s.targets if q.path == "/search"].count("prod") == 0


def test_client_cannot_forge_identity_or_reach_internal_paths():
    s = new_stack()
    u = next(iter(s.app.users))
    b = Browser(s, headers={"X-User": u, "X-Internal-Auth": "x"})
    assert b.get("/account").status == 401
    for p in ("/auth/check", "/internal/version", "/_mtd/sessions"):
        assert b.get(p).status == 404


def test_forged_cookie_is_ignored():
    s = new_stack()
    b = Browser(s)
    b.cookies["sid"] = "abc.0.deadbeef"
    b.get("/")
    assert b.cookies["sid"] != "abc.0.deadbeef"


def test_neighbour_on_same_address_is_not_diverted():
    """T6: one address, two clients."""
    s = new_stack()
    good, bad = Browser(s), Browser(s, ua="scanner")
    good.get("/")
    for p in SCAN:
        bad.get(p, dt=0.05)
    good.get("/items", dt=1)
    assert bad.session().state == "DIVERTED" and good.session().state == "PASSED"


def test_cross_site_subresource_cannot_frame_a_user():
    """T7: a hostile page makes the victim's browser load bad paths. Cookies are SameSite=Strict, so they are absent."""
    s = new_stack()
    v = Browser(s)
    v.get("/")
    f = Browser(s, keep_cookies=False)
    for p in SCAN:
        assert f.get(p, dt=0.05, headers={"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "image"}).status == 403
    v.get("/items", dt=1)
    assert v.session().state == "PASSED"
    assert s.last_target == "prod"


def test_diversion_event_has_history_and_strict_schema():
    s = new_stack()
    b = Browser(s, ua="scanner")
    for p in SCAN:
        b.get(p, dt=0.05)
    e = [x for x in s.ledger.events if x["kind"] == "divert"][0]
    ev = DivertEvent.from_dict({k: v for k, v in e.items() if k in DivertEvent.fields()})
    assert ev.prior_sessions == 0 and ev.score >= s.params.divert_threshold
    with pytest.raises(SchemaError):
        DivertEvent.from_dict({"session": "x"})


def test_internal_signature():
    k = b"k" * 32
    h = sign(k, "POST", "/a", b"{}", 100.0)
    assert verify(k, "POST", "/a", b"{}", h, 101.0)
    assert not verify(k, "POST", "/b", b"{}", h, 101.0)
    assert not verify(k, "POST", "/a", b"{}", h, 200.0)
    assert not verify(k, "POST", "/a", b"{}", None, 100.0)


async def test_real_http_scan_and_normal_user(http_stack):
    base = http_stack.url
    async with ClientSession(cookie_jar=CookieJar(unsafe=True), headers={"User-Agent": "scanner"}) as c:
        for p in SCAN:
            async with c.get(base + p) as r:
                last = r.status
    assert last in (200, 404)
    assert http_stack.gate.states().get("DIVERTED") == 1
    async with ClientSession(cookie_jar=CookieJar(unsafe=True), headers={"User-Agent": "Mozilla/5.0"}) as c:
        async with c.get(base + "/items") as r:
            assert r.status == 200 and "href" in await r.text()
    assert http_stack.gate.states().get("DIVERTED") == 1


async def test_upstreams_refuse_unsigned_calls(http_stack):
    async with ClientSession() as c:
        for u in (http_stack.app_url, http_stack.decoy_url):
            async with c.get(u + "/") as r:
                assert r.status == 403


def test_client_cannot_use_the_internal_rpc_method():
    s = new_stack()
    u = next(iter(s.app.users))
    b = Browser(s)
    s.targets = []
    for m, p in (("RPC", "/auth/code"), ("RPC", "/anything"), ("GET", "/auth/code")):
        assert b.do(m, p, {"user": u, "code": s.app.users[u].code}).status == 404
    assert s.targets == []           # nothing was forwarded


def test_cookieless_clients_are_grouped_by_fingerprint_not_address():
    s = new_stack()
    bad, good = Browser(s, ua="scanner", keep_cookies=False), Browser(s, keep_cookies=False)
    for p in SCAN:
        bad.get(p, dt=0.05)
    assert s.last_target == "decoy"
    good.get("/items")
    assert s.last_target == "prod"


def test_login_without_a_cookie_does_not_log_in_other_cookieless_clients():
    s = new_stack()
    a, b = Browser(s, keep_cookies=False), Browser(s, keep_cookies=False)
    assert a.login(next(iter(s.app.users))).status == 200
    assert b.get("/account").status == 401


def test_login_changes_the_session_cookie():
    s = new_stack()
    b = Browser(s)
    b.get("/")
    old = b.cookies["sid"]
    b.login(next(iter(s.app.users)))
    assert b.cookies["sid"] != old and b.get("/account").status == 200
    assert Browser(s).do("GET", "/account", headers={}).status == 401


async def test_real_http_login_then_account(http_stack):
    u = next(iter(http_stack.shop.users.values()))
    async with ClientSession(cookie_jar=CookieJar(unsafe=True), headers={"User-Agent": "Mozilla/5.0"}) as c:
        await c.get(http_stack.url + "/")
        async with c.post(http_stack.url + "/login", json={"user": u.name, "password": u.password}) as r:
            assert r.status == 200
        async with c.get(http_stack.url + "/account") as r:
            assert r.status == 200 and u.address in await r.text()
