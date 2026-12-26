"""G3: an innocent diverted session returns to production end to end. Attackers do not talk their way out cheaply."""
import math
import pytest
from aiohttp import ClientSession, CookieJar
from helpers import Browser, new_stack
from src.common.config import Params
from src.lawyer.lawyer import Lawyer

BAD = [f"/missing{i}" for i in range(12)]


def diverted(s, user=None, trusted=False, **k):
    b = Browser(s, **k)
    b.get("/")
    if trusted:
        b.cookies["dev"] = s.gate.trust(user, b.session().group)
    if user:
        b.login(user, dt=5)
    hit_broken_links(b)
    return b


def hit_broken_links(b, dt=0.3):
    """Bad paths until diverted, and none after: an innocent user following a bad bookmark folder."""
    for p in BAD:
        b.get(p, dt=dt)
        if b.session().state != "PASSED" and b.session().state != "PROBATION":
            return


def browse(b, n, dt=3):
    out = []
    for i in range(n):
        out.append(b.get(["/", "/items", f"/items/{i % 8 + 1}"][i % 3], dt=dt))
    return out


def code(s, u):
    return s.app.users[u].code


def test_known_user_is_released_without_interruption_and_gets_real_data():
    s = new_stack()
    b = diverted(s, "user001", trusted=True)
    old = b.cookies["sid"]
    rs = browse(b, 6)
    assert all(r.status == 200 for r in rs)
    assert b.session().state == "PROBATION" and b.cookies["sid"] != old
    r = b.get("/account")
    assert s.last_target == "prod" and s.app.users["user001"].address in r.body


def test_unknown_user_is_released_after_step_up():
    s = new_stack()
    b = diverted(s, "user001")
    rs = browse(b, 7)
    assert rs[-1].status == 401 and "/verify" in rs[-1].body
    r = b.do("POST", "/verify", {"code": code(s, "user001")}, dt=20)
    assert r.status == 200 and b.session().state == "PROBATION"


def test_step_up_works_for_someone_who_was_not_logged_in():
    s = new_stack()
    b = diverted(s)
    browse(b, 7)
    u = s.app.users["user002"]
    b.do("POST", "/verify", {"user": u.name, "password": u.password, "code": u.code}, dt=20)
    assert b.session().state == "PROBATION" and b.session().user == u.name


def test_step_up_is_offered_once_then_denied():
    s = new_stack()
    b = diverted(s, "user001")
    browse(b, 7)
    for _ in range(3):
        b.do("POST", "/verify", {"code": "nope"}, dt=5)
    assert b.session().state == "DENIED"
    r = b.do("POST", "/verify", {"code": code(s, "user001")})
    assert r.status == 403 and b.session().state == "DENIED"


def test_ignoring_the_step_up_is_denied_after_its_limit():
    s = new_stack()
    b = diverted(s, "user001")
    browse(b, 7)
    b.get("/", dt=s.params.stepup_limit + 1)
    assert b.session().state == "DENIED"


def test_good_behaviour_alone_never_releases():
    s = new_stack(params_update={"ceiling": 1e9})
    b = diverted(s)
    browse(b, 200, dt=2)
    assert b.session().state == "DIVERTED"


def test_probing_in_the_decoy_is_denied_even_for_a_known_device():
    s = new_stack()
    b = diverted(s, "user001", trusted=True)
    for i in range(6):
        b.get("/search", query={"q": "' or 1=1 --"}, dt=1)
    assert b.session().state in ("DENIED", "LOCKED")


def test_denied_expires_but_suspicion_remains():
    s = new_stack()
    b = diverted(s, "user001")
    browse(b, 7)
    b.get("/", dt=s.params.stepup_limit + 1)
    b.get("/", dt=s.params.denied_ttl + 1)
    x = b.session()
    assert x.state in ("NEW", "PASSED") and x.user is None and s.gate.prior(x, s.clock()) > 0


def test_old_cookie_stops_working_after_release():
    s = new_stack()
    b = diverted(s, "user001", trusted=True)
    old = b.cookies["sid"]
    browse(b, 6)
    t = Browser(s)
    t.cookies["sid"] = old
    assert t.get("/account").status in (401, 409)
    assert t.get("/account", dt=60).status == 401


def release(s, b, user):
    browse(b, 7)
    r = b.do("POST", "/verify", {"code": code(s, user)}, dt=5)
    assert b.session().state == "PROBATION"
    return r


def test_replay_only_allowlisted_writes_and_ask_for_the_rest():
    s = new_stack()
    b = diverted(s, "user001")
    u = s.app.users["user001"]
    n = len(u.orders)
    b.do("PUT", "/api/nickname", {"value": "zed"})
    b.do("PUT", "/api/address", {"value": "5 New Road"})
    b.do("POST", "/api/orders", {"item": 3})
    r = release(s, b, "user001")
    assert u.nickname == "zed" and u.address == "5 New Road" and len(u.orders) == n
    assert "send these again" in r.body and "/api/orders" in [e["path"] for e in b.session().resubmit]


def test_replay_refuses_a_stale_write():
    s = new_stack()
    b = diverted(s, "user001")
    b.do("PUT", "/api/nickname", {"value": "old-intent"})
    other = Browser(s, addr="10.0.0.77")
    other.get("/"), other.login("user001"), other.do("PUT", "/api/nickname", {"value": "newer"}, dt=1)
    release(s, b, "user001")
    assert s.app.users["user001"].nickname == "newer"


def test_sensitive_write_is_not_replayed_without_a_fresh_check():
    s = new_stack()
    b = diverted(s, "user001", trusted=True)
    before = s.app.users["user001"].address
    b.do("PUT", "/api/address", {"value": "Thief Street"}, dt=1)
    b.do("PUT", "/api/nickname", {"value": "ok"}, dt=1)
    browse(b, 6)
    assert b.session().state == "PROBATION"
    assert s.app.users["user001"].address == before and s.app.users["user001"].nickname == "ok"


def test_writes_made_under_another_account_are_not_replayed():
    s = new_stack()
    b = diverted(s, "user001")
    b.do("PUT", "/api/nickname", {"value": "mixed"})
    b.login("user002")
    browse(b, 7)
    b.do("POST", "/verify", {"code": code(s, "user002")}, dt=5)
    assert "mixed" not in (s.app.users["user001"].nickname, s.app.users["user002"].nickname)


def test_probation_limits_rate_and_sensitive_actions_then_clears():
    s = new_stack()
    b = diverted(s, "user001", trusted=True)
    browse(b, 6)
    assert b.do("POST", "/api/transfer", {"to": "x", "amount": 5}, dt=1).status == 401 and not s.app.transfers
    assert b.do("POST", "/verify", {"code": code(s, "user001")}, dt=5).status == 200
    assert b.do("POST", "/api/transfer", {"to": "x", "amount": 5}, dt=1).status == 202 and s.app.transfers
    assert 429 in [b.get("/items", dt=.05).status for _ in range(24)]
    b.s.clock.t += 30
    browse(b, 60, dt=3)
    assert b.session().state == "CLEARED"


def test_second_diversion_after_release_then_third_is_denied():
    s = new_stack(params_update={"release_max": 9})
    b = diverted(s, "user001")
    release(s, b, "user001")
    hit_broken_links(b, dt=2)
    assert b.session().state == "DIVERTED"
    release(s, b, "user001")
    hit_broken_links(b, dt=2)
    assert b.session().state == "DENIED"


def test_releases_are_limited_per_account_across_new_sessions():
    s = new_stack()
    got = []
    for i in range(4):
        b = diverted(s, "user001", addr=f"10.1.0.{i}")
        browse(b, 7)
        b.do("POST", "/verify", {"code": code(s, "user001")}, dt=5)
        got.append(b.session().state)
    assert got == ["PROBATION"] * s.params.release_max + ["DENIED"] * (4 - s.params.release_max)


def test_release_can_be_revoked():
    s = new_stack()
    b = diverted(s, "user001", trusted=True)
    browse(b, 6)
    s.gate.revoke(b.session().id, "test")
    b.get("/")
    assert s.last_target == "decoy"


def test_full_queue_never_releases_and_offers_step_up():
    s = new_stack(params_update={"queue_max": 0})
    b = diverted(s, "user001", trusted=True)
    r = b.get("/", dt=1)
    assert b.session().state == "DIVERTED" and "/verify" in r.body


def test_one_group_cannot_fill_the_queue():
    p = Params(queue_max=20, queue_group_max=3)
    l = Lawyer(p)
    assert [l.admit(f"a{i}", "g1", 0) for i in range(5)] == [True] * 3 + [False] * 2
    assert l.admit("b", "g2", 0)


def test_lawyer_failure_keeps_the_session_diverted():
    s = new_stack()
    b = diverted(s, "user001", trusted=True)
    s.lawyer_down = True
    browse(b, 8)
    assert b.session().state in ("DIVERTED", "DENIED")


def test_every_verdict_logs_evidence_and_reasons():
    s = new_stack()
    b = diverted(s, "user001", trusted=True)
    browse(b, 6)
    v = [e for e in s.ledger.events if e["kind"] == "verdict"][-1]
    assert v["decision"] == "release" and v["llr"] and v["reasons"]


def test_sequential_test_bounds_and_cap():
    p = Params()
    l = Lawyer(p)
    assert math.isclose(l.upper, math.log((1 - p.beta) / p.alpha)) and math.isclose(l.lower, math.log(p.beta / (1 - p.alpha)))
    e = l.evidence({"task": 500, "odd": 0, "probe": 0, "bait": 0, "identity": "none", "stepup": "none"})
    assert e["behaviour"] <= p.behaviour_cap < l.upper


def test_lost_session_is_reachable_through_recovery():
    s = new_stack(params_update={"recovery": True})
    b = diverted(s, "user001")
    s.gate.lock(b.session(), "test")
    u = s.app.users["user001"]
    assert b.do("POST", "/recover", {"user": u.name, "password": u.password, "code": "bad"}).status == 401
    assert b.do("POST", "/recover", {"user": u.name, "password": u.password, "code": u.code}).status == 200
    x = b.session()
    assert x.state in ("NEW", "PASSED") and s.gate.prior(x, s.clock()) > 0


@pytest.mark.parametrize("arm,ok", [("E1", "DENIED"), ("E2", "DIVERTED"), ("E3", "PROBATION"), ("E4", "PROBATION"), ("E5", "PROBATION")])
def test_other_arms(arm, ok):
    s = new_stack(params_update={"arm": arm})
    b = Browser(s)
    b.get("/"), b.login("user001", dt=5)
    hit_broken_links(b)
    if arm == "E5":
        assert "/verify" in b.get("/", dt=1).body
        b.do("POST", "/verify", {"code": code(s, "user001")}, dt=5)
    else:
        browse(b, 8)
    assert b.session().state == ok


async def test_end_to_end_over_real_http(http_stack):
    u = http_stack.shop.users["user001"]
    async with ClientSession(cookie_jar=CookieJar(unsafe=True), headers={"User-Agent": "Mozilla/5.0"}) as c:
        async def get(p):
            async with c.get(http_stack.url + p) as r:
                return r.status, await r.text()
        await get("/")
        await c.post(http_stack.url + "/login", json={"user": u.name, "password": u.password})
        for p in BAD:
            await get(p)
        assert u.address not in (await get("/account"))[1]          # now in the decoy
        await c.put(http_stack.url + "/api/nickname", json={"value": "back-again"})
        http_stack.gate.p.ceiling = 0
        assert (await get("/"))[0] == 401
        await c.post(http_stack.url + "/verify", json={"code": u.code})
        assert u.address in (await get("/account"))[1] and u.nickname == "back-again"


@pytest.mark.parametrize("arm", ["E5", "E6"])
def test_step_up_with_full_credentials_wins_over_whoever_is_logged_in(arm):
    """Shared computer: a relative is logged in, and the person proves who they are."""
    s = new_stack(params_update={"arm": arm, "ceiling": 0})
    b = diverted(s, "user009")
    b.get("/", dt=1)
    u = s.app.users["user001"]
    b.do("POST", "/verify", {"user": u.name, "password": u.password, "code": u.code}, dt=5)
    assert b.session().user == "user001"


def test_a_bad_sign_never_counts_in_favour_of_release():
    """Tuning data can suggest that one payload is typical of customers. An attacker would then send exactly one."""
    import copy
    p = Params()
    p.likelihood = copy.deepcopy(p.likelihood)
    for g, cats in {"behaviour": ("odd", "odd_many", "probe", "probe_many"), "bait": ("yes",), "identity": ("fails", "many"), "stepup": ("fail",)}.items():
        for c in cats:
            p.likelihood[g][c] = [.9, .01]
    base = {"task": 0, "odd": 0, "probe": 0, "bait": 0, "identity": "none", "stepup": "none"}
    for bad in ({"probe": 1}, {"probe": 9}, {"odd": 1}, {"odd": 9}, {"bait": 1}, {"identity": "fails"}, {"identity": "many"}, {"stepup": "fail"}):
        e = Lawyer(p).evidence({**base, **bad})
        g = "behaviour" if {"probe", "odd"} & set(bad) else next(iter(bad))
        assert e[g] <= 0, bad
