"""G5: failover and capped rotation, with real HTTP servers for the parts that serve users."""
import asyncio, json, time
import pytest
from aiohttp import ClientSession, CookieJar, web
from src.central.central import Central, CentralClient
from src.commander.commander import Commander
from src.common.ledger import Ledger
from src.investigator.investigator import investigate
from src.operator.operator import Operator
from src.rotator.rotator import Rotator
from src.spinner.spinner import Spinner, Refused, LIBRARY

KEY = b"test-key-test-key-test-key-test-"


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


class FakeDriver:
    """Counts what runs, the way a cluster would."""

    def __init__(self, delay=0.0, broken=False):
        self.up, self.peak, self.delay, self.broken = {}, 0, delay, broken

    async def start(self, name, config, port):
        self.up[name] = (config, port)
        self.peak = max(self.peak, len(self.up))
        await asyncio.sleep(self.delay)
        return f"http://{name}:{port}"

    async def healthy(self, url):
        return not self.broken

    async def stop(self, name):
        self.up.pop(name, None)


class FakeFunnel:
    def __init__(self):
        self.url, self.busy, self.epoch = None, 0, None

    async def point(self, url):
        self.url = url

    async def in_flight(self, url):
        return self.busy

    async def promote(self, epoch):
        self.epoch = epoch
        return True


def setup(cap=3, central=None, **k):
    clock = Clock()
    central = central or Central(KEY, clock)
    drv = FakeDriver(**k)
    c = Commander(Spinner(KEY, drv, clock), CentralClient(central), {"a": FakeFunnel(), "b": FakeFunnel()}, clock, Ledger(), cap=cap, drain_timeout=.3)
    return c, drv, central, clock


# Operator ---------------------------------------------------------------------------------------------------------
def test_operator_reports_each_outage_once_and_the_recovery():
    clock, seen = Clock(), []
    o = Operator("funnel", clock, seen.append, timeout=3)
    o.beat("a")
    for _ in range(10):
        clock.t += 1
        o.tick()
    assert [e.kind for e in seen] == ["heartbeat_missed"]
    o.beat("a")
    assert [e.kind for e in seen] == ["heartbeat_missed", "heartbeat_back"]


# Commander and spinner --------------------------------------------------------------------------------------------
async def test_cap_holds_under_a_burst_of_rotations():
    """Finding A11: the June PoC sent 10 spins with a cap of 3."""
    c, drv, _, _ = setup(delay=.01)
    await c.start()
    await asyncio.gather(*(c.rotate("test") for _ in range(20)))
    assert drv.peak <= 3 and len(drv.up) >= 1
    assert c.funnels["a"].url in {f"http://{n}:{p}" for n, (_, p) in drv.up.items()}


async def test_nothing_spins_when_the_cap_is_one():
    c, drv, _, _ = setup(cap=1)
    await c.start()
    old = c.funnels["a"].url
    assert not await c.rotate("test")
    assert drv.peak == 1 and c.funnels["a"].url == old


async def test_warm_instance_is_reused():
    c, drv, _, _ = setup()
    await c.start()
    await c.warm()
    n = set(drv.up)
    assert await c.rotate("test") and set(drv.up) <= n


async def test_rotation_changes_address_and_port_and_drains_the_old_one():
    c, drv, _, _ = setup()
    await c.start()
    old = c.funnels["a"].url
    c.funnels["a"].busy = 1
    t = asyncio.create_task(c.rotate("test"))
    await asyncio.sleep(.1)
    assert c.funnels["a"].url != old and len(drv.up) == 2       # traffic moved, old one still finishing its work
    c.funnels["a"].busy = 0
    await t
    assert len(drv.up) == 1


async def test_unhealthy_new_instance_never_gets_traffic():
    c, drv, _, _ = setup()
    await c.start()
    old = c.funnels["a"].url
    drv.broken = True
    assert not await c.rotate("test")
    assert c.funnels["a"].url == old and len(drv.up) == 1


async def test_spinner_accepts_only_known_configs_and_valid_tokens():
    clock = Clock()
    s, central = Spinner(KEY, FakeDriver(), clock), Central(KEY, clock)
    tok = central.token("commander")
    await s.spin(tok, LIBRARY[0])
    for bad_tok, conf in ((tok, "../evil"), (tok + "0", LIBRARY[0]), (None, LIBRARY[0]), (central.token("someone-else"), LIBRARY[0])):
        with pytest.raises(Refused):
            await s.spin(bad_tok, conf)
    clock.t += 1e6
    with pytest.raises(Refused):
        await s.spin(tok, LIBRARY[0])


async def test_pod_breach_rotates_at_once():
    c, drv, _, _ = setup()
    await c.start()
    old = c.funnels["a"].url
    await c.on_event({"kind": "pod_breach", "t": 0.0, "source": "falco", "detail": {"instance": c.active}})
    assert c.funnels["a"].url != old
    assert c.ledger.events[-1]["kind"] == "rotated"


async def test_a_breached_instance_is_never_reused():
    c, drv, _, _ = setup()
    await c.start()
    await c.warm()
    w = c.warm_name()
    await c.on_event({"kind": "pod_breach", "t": 0.0, "source": "falco", "detail": {"instance": w}})
    assert w not in drv.up and c.active != w


# Central ----------------------------------------------------------------------------------------------------------
async def test_central_down_keeps_serving_and_failover_but_accepts_no_change():
    c, drv, central, clock = setup()
    await c.start()
    central.record("t1", "pattern-x")
    central.approve("t1", "reviewer", central.review_code("t1"))
    await c.refresh()
    assert c.rules == ["pattern-x"]
    central.down = True
    clock.t += 1e6                                  # the token has expired
    await c.refresh()
    old = c.funnels["a"].url
    assert c.rules == ["pattern-x"] and not await c.rotate("test") and c.funnels["a"].url == old
    await c.on_event({"kind": "heartbeat_missed", "t": 0.0, "source": "operator-funnel", "detail": {"component": "a"}})
    assert c.active_funnel == "b" and c.funnels["b"].epoch == 2


def test_new_rules_need_a_person():
    c = Central(KEY, Clock())
    c.record("t1", "pattern-x")
    assert c.rules() == []
    with pytest.raises(PermissionError):
        c.approve("t1", "commander", "guess")
    c.approve("t1", "reviewer", c.review_code("t1"))
    assert c.rules() == ["pattern-x"]


# Rotator ----------------------------------------------------------------------------------------------------------
def test_rotation_times_are_jittered_and_bounded():
    r = Rotator(100, .3)
    v = [r.next_delay() for _ in range(500)]
    assert min(v) >= 70 and max(v) <= 130 and len({round(x) for x in v}) > 20


# Investigator -----------------------------------------------------------------------------------------------------
def test_investigator_verdicts(tmp_path):
    p = tmp_path / "log"
    l = Ledger(p)
    l.append("heartbeat_missed", 10, component="app-1")
    before = p.read_bytes()
    assert investigate(p, "app-1", 10)["verdict"] == "crash"
    l.append("pod_breach", 9, instance="app-1")
    assert investigate(p, "app-1", 10)["verdict"] == "breach"
    assert investigate(p, "app-2", 10)["verdict"] == "inconclusive"
    assert investigate(p, "app-1", 10, budget=0)["verdict"] == "inconclusive"
    assert p.read_bytes().startswith(before)
    text = p.read_text().replace("app-1", "app-9", 1)
    p.write_text(text)
    r = investigate(p, "app-1", 10)
    assert r["verdict"] == "inconclusive" and "altered" in r["why"]


# Failover with real servers ---------------------------------------------------------------------------------------
@pytest.fixture
async def pair(serve):
    from app.server import make_app
    from app.shop import Shop
    from src.common.config import Params
    from src.decoy.decoy import Decoy
    from src.funnel.server import make_funnel
    from src.lawyer.lawyer import Lawyer

    class P:
        pass
    h, p = P(), Params()
    h.shop = Shop(1)
    up = {"prod": (await serve(make_app(h.shop, KEY)))[1], "decoy": (await serve(make_app(Decoy(), KEY)))[1], "lawyer": (await serve(make_app(Lawyer(p), KEY)))[1]}
    h.b = make_funnel(KEY, dict(up), p, active=False)
    h.rb, h.b_url = await serve(h.b)
    h.a = make_funnel(KEY, dict(up), p, active=True, epoch=1, peer=h.b_url)
    h.ra, h.a_url = await serve(h.a)
    return h


async def control(url, path, body):
    from src.funnel.control import signed_post
    async with ClientSession() as c:
        return await signed_post(c, KEY, url + path, body)


async def test_failover_keeps_logins_and_diversions_and_fences_the_old_active(pair):
    u = pair.shop.users["user001"]
    jar = lambda: CookieJar(unsafe=True)
    async with ClientSession(cookie_jar=jar(), headers={"User-Agent": "Mozilla"}) as good, ClientSession(cookie_jar=jar(), headers={"User-Agent": "scan"}) as bad:
        await good.get(pair.a_url + "/")
        await good.post(pair.a_url + "/login", json={"user": u.name, "password": u.password})
        for i in range(12):
            await bad.get(pair.a_url + f"/zz{i}")
        assert pair.a["gate"].states()["DIVERTED"] == 1
        async with good.get(pair.b_url + "/") as r:
            assert r.status == 503                                  # the passive one does not serve
        s, _ = await control(pair.b_url, "/_control/promote", {"epoch": 2})
        assert s == 200
        sid = {c.key: c.value for c in good.cookie_jar}["sid"]
        async with ClientSession(cookies={"sid": sid}, cookie_jar=jar(), headers={"User-Agent": "Mozilla"}) as c:
            async with c.get(pair.b_url + "/account", cookies={"sid": sid}) as r:
                assert r.status == 200 and u.address in await r.text()      # still logged in
        assert pair.b["gate"].states()["DIVERTED"] == 1                     # still diverted
        async with good.get(pair.a_url + "/account") as r:                  # the old active wakes up
            assert r.status == 503
        async with good.get(pair.a_url + "/") as r:
            assert r.status == 503 and not pair.a["active"]


async def test_control_calls_need_a_signature_and_a_newer_epoch(pair):
    async with ClientSession() as c:
        for p in ("promote", "point", "sync"):
            async with c.post(pair.a_url + f"/_control/{p}", json={"epoch": 9}) as r:
                assert r.status == 403
    assert (await control(pair.b_url, "/_control/promote", {"epoch": 2}))[0] == 200
    assert (await control(pair.b_url, "/_control/promote", {"epoch": 2}))[0] == 409
    assert (await control(pair.b_url, "/_control/promote", {"epoch": 1}))[0] == 409


async def test_signed_control_call_cannot_be_replayed(pair):
    from src.common.auth import sign
    raw = json.dumps({"name": "prod", "url": "http://127.0.0.1:1", "nonce": "n1"}).encode()
    h = {"X-Internal-Auth": sign(KEY, "POST", "/_control/point", raw, time.time())}
    async with ClientSession() as c:
        async with c.post(pair.a_url + "/_control/point", data=raw, headers=h) as r:
            assert r.status == 200
        async with c.post(pair.a_url + "/_control/point", data=raw, headers=h) as r:
            assert r.status == 409


async def test_rotation_under_load_breaks_no_request(serve):
    """Real servers: the app tier moves five times while clients keep asking."""
    from app.front import make_front
    from app.server import make_app
    from app.shop import Shop
    from src.common.config import Params
    from src.decoy.decoy import Decoy
    from src.funnel.control import FunnelClient
    from src.funnel.server import make_funnel
    store = (await serve(make_app(Shop(1), KEY)))[1]

    class Local:
        def __init__(self):
            self.r = {}

        async def start(self, name, config, port):
            self.r[name], url = await serve(make_front(KEY, store, delay=.05))
            return url

        async def healthy(self, url):
            async with ClientSession() as c, c.get(url + "/_health") as r:
                return r.status == 200

        async def stop(self, name):
            await self.r.pop(name).cleanup()
    decoy = (await serve(make_app(Decoy(), KEY)))[1]
    _, url = await serve(make_funnel(KEY, {"prod": store, "decoy": decoy}, Params(), active=True, epoch=1))
    async with ClientSession() as cs:
        c = Commander(Spinner(KEY, Local(), time.time), CentralClient(Central(KEY, time.time)), {"a": FunnelClient(cs, KEY, url)}, time.time, Ledger(), cap=3)
        await c.start()
        codes, stop = [], False

        async def client(i):
            async with ClientSession(cookie_jar=CookieJar(unsafe=True), headers={"User-Agent": f"Mozilla {i}"}) as b:
                while not stop:
                    async with b.get(url + "/items") as r:
                        codes.append(r.status)
                    await asyncio.sleep(.1)
        ts = [asyncio.create_task(client(i)) for i in range(20)]
        for _ in range(5):
            await asyncio.sleep(.1)
            assert await c.rotate("timer")
        stop = True
        await asyncio.gather(*ts)
    assert len(codes) > 40 and set(codes) == {200}


async def test_commander_service_starts_heals_and_fails_over(serve):
    """The real commander, central, funnel and app servers, with instances started in this process."""
    from app.front import make_front
    from app.server import make_app
    from app.shop import Shop
    from src.central.server import make_central
    from src.commander.server import make_commander
    from src.common.config import Params
    from src.decoy.decoy import Decoy
    from src.funnel.server import make_funnel
    store = (await serve(make_app(Shop(1), KEY)))[1]
    decoy = (await serve(make_app(Decoy(), KEY)))[1]
    central = (await serve(make_central(KEY)))[1]

    class Local:
        def __init__(self):
            self.r, self.peak = {}, 0

        async def start(self, name, config, port):
            self.r[name], url = await serve(make_front(KEY, store))
            self.peak = max(self.peak, len(self.r))
            return url

        async def healthy(self, url):
            return True

        async def stop(self, name):
            await self.r.pop(name).cleanup()
    fa, fb = (make_funnel(KEY, {"decoy": decoy}, Params(), active=False, epoch=0) for _ in range(2))
    (ra, ua), (_, ub) = await serve(fa), await serve(fb)
    drv = Local()
    _, cu = await serve(make_commander(KEY, drv, {"a": ua, "b": ub}, central, falco_token="t0k", tick=.05))

    async def until(f, n=100):
        for _ in range(n):
            if await f():
                return True
            await asyncio.sleep(.05)
        return False
    state = lambda: control(cu, "/state", {})

    async def page(url):
        async with ClientSession() as c, c.get(url + "/items") as r:
            return r.status

    async def up():
        return await page(ua) == 200
    assert await until(up)
    assert await page(ub) == 503                                     # exactly one funnel serves
    for _ in range(6):
        assert (await control(cu, "/rotate", {}))[1]["ok"]
        assert await page(ua) == 200                                 # never pointed at a stopped instance
    assert drv.peak <= 3
    await ra.cleanup()
    assert (await control(cu, "/event", {"kind": "heartbeat_missed", "t": 0.0, "source": "operator-funnel", "detail": {"component": "a"}}))[0] == 200

    async def moved():
        return await page(ub) == 200
    assert await until(moved)
    s = (await state())[1]
    assert s["funnel"] == "b"
    bad = s["active"]
    async with ClientSession() as c:
        async with c.post(cu + "/falco/wrong", json={}) as r:
            assert r.status == 403
        async with c.post(cu + "/falco/t0k", json={"rule": "shell", "output_fields": {"k8s.pod.name": bad}}) as r:
            assert r.status == 200
    assert (await state())[1]["active"] != bad and bad not in drv.r and await page(ub) == 200


def test_servers_load_the_same_frozen_settings_as_the_experiment():
    from sim.experiment import plans
    from src.common.config import Params
    from src.funnel.settings import from_env
    base, p = plans()
    for arm, upd in p["main"].items():
        got = from_env({"MTD_PARAMS": "experiments/configs/frozen.json", "MTD_ARM": arm}).to_dict()
        want = Params(**{**base.to_dict(), **upd}).to_dict()
        assert {k: v for k, v in got.items() if k != "arm"} == {k: v for k, v in want.items() if k != "arm"}
        assert arm == "E0" or got["arm"] == want["arm"]
