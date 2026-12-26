"""Regression tests from the hostile review after G3. Each one failed before its fix."""
from helpers import Browser, new_stack
from test_g3 import browse, code, diverted, release, hit_broken_links


def test_step_up_does_not_carry_over_to_another_account():
    s = new_stack()
    b = diverted(s, "user001")
    release(s, b, "user001")
    b.login("user002")
    assert b.do("POST", "/api/transfer", {"to": "x", "amount": 1}).status == 401 and not s.app.transfers


def test_password_guessing_through_verify_is_scored():
    s = new_stack()
    b = Browser(s)
    b.get("/")
    for i in range(12):
        b.do("POST", "/verify", {"user": f"user{i:03d}", "password": "x", "code": "1"}, dt=1)
    assert b.session().state != "PASSED"


def test_parallel_guesses_cannot_pass_the_login_limit():
    s = new_stack()
    b = Browser(s)
    b.get("/")
    from src.common.web import Req
    asked = 0
    for i in range(30):                     # all start before any answer comes back
        g = s.gate.handle(Req("POST", "/login", {}, b.headers, {"user": "user001", "password": str(i)}, dict(b.cookies), b.addr))
        try:
            target, q = next(g)
            asked += q.path == "/auth/check"
        except StopIteration:
            pass
    assert asked <= s.params.login_max_pair


def test_odd_numbers_are_refused_not_crashed():
    s = new_stack()
    b = Browser(s)
    b.get("/"), b.login("user001")
    for v in (float("inf"), float("nan"), -5, 0, True, 10**400):
        assert b.do("POST", "/api/transfer", {"to": "x", "amount": v}, dt=3).status == 400, v
        assert b.do("POST", "/api/orders", {"item": v if v not in (True,) else 99}, dt=3).status == 400, v


def test_memory_is_bounded_and_diverted_sessions_are_kept():
    s = new_stack(params_update={"sessions_max": 200})
    d = diverted(s, "user001")
    for i in range(1000):
        Browser(s, addr=f"4.{i % 250}.{i // 250}.1").get("/", dt=.01)
    assert len(s.gate.sessions) <= 200 and len(s.gate.keyless) <= 200
    assert d.session() and d.session().state == "DIVERTED"


def test_last_of_two_edits_to_one_field_is_replayed():
    s = new_stack()
    b = diverted(s, "user001")
    b.do("PUT", "/api/nickname", {"value": "a"}), b.do("PUT", "/api/nickname", {"value": "b"})
    release(s, b, "user001")
    assert s.app.users["user001"].nickname == "b" and not b.session().resubmit


def test_locked_cookieless_client_does_not_block_a_neighbour():
    s = new_stack()
    a = Browser(s, keep_cookies=False)
    a.get("/")
    s.gate.tripwire(s.gate.group_of(__import__("src.common.web", fromlist=["Req"]).Req("GET", "/", {}, a.headers, {}, {}, a.addr)))
    v = Browser(s)
    assert v.get("/").status == 200
    v.get("/items", dt=1)
    assert s.last_target == "prod"


def test_the_shop_can_be_exploited_in_ways_the_scorer_does_not_recognise():
    """Otherwise every arm would stop every exploit by construction."""
    s = new_stack()
    b = Browser(s)
    b.get("/")
    assert s.app.secret in b.get("/search", query={"q": "x' || 1=1"}, dt=1).body
