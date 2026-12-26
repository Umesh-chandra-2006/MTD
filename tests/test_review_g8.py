"""Regression tests from the hostile review after G8. Each one failed before its fix."""
import asyncio, json, time
from aiohttp import ClientSession
from src.common.auth import sign
from src.common.config import Params
from src.funnel.server import make_funnel

NAMES = ("session", "prod", "decoy", "lawyer", "control", "tripwire")
KEYS = {n: (n * 40)[:40].encode() for n in NAMES}


async def post(url, key, path, body):
    raw = json.dumps({**body, "nonce": str(time.time())}).encode()
    async with ClientSession() as c, c.post(url + path, data=raw, headers={"X-Internal-Auth": sign(key, "POST", path, raw, time.time())}) as r:
        return r.status


async def test_a_key_stolen_from_one_component_opens_nothing_else(serve):
    from app.server import make_app
    from app.shop import Shop
    from src.decoy.decoy import Decoy
    up = {"prod": (await serve(make_app(Shop(1), KEYS["prod"])))[1], "decoy": (await serve(make_app(Decoy(), KEYS["decoy"])))[1]}
    app = make_funnel(KEYS, up, Params())
    _, url = await serve(app)
    async with ClientSession() as c, c.get(url + "/items") as r:
        assert r.status == 200                                            # normal service with separate keys
    for thief in ("prod", "decoy", "lawyer", "tripwire", "session"):
        assert await post(url, KEYS[thief], "/_control/promote", {"epoch": 5}) == 403
        assert await post(url, KEYS[thief], "/_control/point", {"name": "prod", "url": "http://evil"}) == 403
    assert await post(url, KEYS["tripwire"], "/_control/tripwire", {"addr": "9.9.9.9"}) == 200
    assert app["gate"].key == KEYS["session"]
    assert await post(up["prod"], KEYS["decoy"], "/rpc/1", {}) == 403


def test_manifests_give_each_component_only_the_keys_it_needs():
    from deploy.render import everything
    got = {}
    for o in everything()["items"]:
        if o["kind"] == "Deployment":
            env = o["spec"]["template"]["spec"]["containers"][0]["env"]
            got[o["metadata"]["name"]] = {e["valueFrom"]["secretKeyRef"]["key"] for e in env if "valueFrom" in e}
    assert got["store"] == {"prod"} and got["decoy"] == {"decoy"} and got["lawyer"] == {"lawyer"} and got["tripwire"] == {"tripwire"}
    assert got["operator-funnel"] == {"control"} and got["central"] == {"central"}
    assert got["commander"] == {"control", "central", "falco"} and got["funnel-a"] == set(NAMES)


async def test_a_large_body_without_a_length_is_refused(serve):
    app = make_funnel(KEYS, {}, Params(), active=True, peer="http://127.0.0.1:1", public_port=-1)
    _, url = await serve(app)
    app_port = int(url.rsplit(":", 1)[1])

    async def big():
        for _ in range(64):
            yield b"x" * 65536
    async with ClientSession() as c, c.post(url + "/login", data=big()) as r:
        assert r.status == 413


async def test_event_memory_is_bounded(serve):
    app = make_funnel(KEYS, {}, Params(), keep_events=50)
    _, url = await serve(app)
    async with ClientSession(headers={"User-Agent": "scan"}) as c:
        for i in range(30):
            app["gate"].ledger.append("x", 0)
            app["gate"].ledger.append("x", 0)
            async with c.get(url + f"/z{i}"):
                pass
    assert len(app["gate"].ledger.events) <= 52


async def test_regular_sync_sends_only_what_changed(serve):
    from src.funnel import server
    sent = []
    b = make_funnel(KEYS, {}, Params(), active=False, epoch=0)
    _, ub = await serve(b)
    a = make_funnel(KEYS, {}, Params(), peer=ub, sync_every=.05)
    real = server.export
    server.export = lambda g, s=None: sent.append(None if s is None else len(s)) or real(g, s)
    try:
        _, ua = await serve(a)
        async with ClientSession() as c:
            for i in range(20):
                async with c.get(ua + "/", headers={"User-Agent": f"u{i}"}):
                    pass
        await asyncio.sleep(1.3)                  # changes of the last second are sent again on purpose
        sent.clear()
        await asyncio.sleep(.3)
    finally:
        server.export = real
    assert len(b["gate"].sessions) == 20
    assert sent.count(None) <= 1 and all(n == 0 for n in sent if n is not None)


async def test_a_funnel_that_starts_late_gets_the_whole_state(serve):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    from aiohttp import web
    a = make_funnel(KEYS, {}, Params(), peer=f"http://127.0.0.1:{port}", sync_every=.05)
    _, ua = await serve(a)
    async with ClientSession() as c:
        async with c.get(ua + "/"):
            pass
    await asyncio.sleep(.2)
    b = make_funnel(KEYS, {}, Params(), active=False, epoch=0)
    r = web.AppRunner(b)
    await r.setup()
    await web.TCPSite(r, "127.0.0.1", port).start()
    await asyncio.sleep(.4)
    n = len(b["gate"].sessions)
    await r.cleanup()
    assert n == 1
