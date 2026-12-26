"""The funnel: an L7 reverse proxy that ends every client connection and holds session state.

Two copies run. The active one serves and copies its state to the passive one. Every upstream call carries the epoch
number of the funnel that sent it, and upstreams refuse a lower epoch than the highest they have seen. So a funnel that
was replaced cannot act any more, even if it wakes up later and still believes it is in charge.
"""
import asyncio, json, os, time
from collections import Counter
from aiohttp import web, ClientSession, ClientTimeout, ClientError
from src.common.auth import sign, verify
from src.common.ledger import Ledger
from src.common.web import Req, Resp, to_dict
from src.funnel.control import signed_post
from src.funnel.settings import from_env
from src.funnel.replica import export, load
from src.gateway.gate import Gate

MAX_BODY = 64 * 1024
INTERNAL = ("/_control/", "/_health")
KEY_NAMES = ("session", "prod", "decoy", "lawyer", "control", "tripwire")


async def read_request(r: web.Request) -> Req:
    body = {}
    if r.can_read_body:
        raw = await r.read()
        try:
            body = json.loads(raw) if r.content_type == "application/json" else dict(await r.post())
        except ValueError:
            body = {"raw": raw.decode("latin1")[:2000]}
        if not isinstance(body, dict):
            body = {"raw": str(body)[:2000]}
    return Req(r.method, r.path, dict(r.query), dict(r.headers), body, dict(r.cookies), r.remote or "")


def make_funnel(key, upstreams, params, ledger=None, active=True, epoch=1, peer=None, public_port=None, sync_every=0.5, keep_events=50_000):
    """`key` is one key, or a dict with one key per neighbour, so that a key stolen from one part opens nothing else.
    `public_port`: when set, control and health paths are not available on that port."""
    keys = key if isinstance(key, dict) else dict.fromkeys(KEY_NAMES, key)
    app = web.Application(client_max_size=64 * 1024 * 1024 if peer or not active else MAX_BODY)
    app["gate"] = gate = Gate(params, keys["session"], ledger or Ledger(), time.time)
    app["up"], app["active"], app["epoch"], app["busy"], app["nonces"], app["http"], app["dropped"] = upstreams, active, epoch, Counter(), {}, None, 0
    down = lambda: web.Response(status=503, text="not active")

    async def call(target, q: Req) -> Resp:
        raw, url, path = json.dumps(to_dict(q)).encode(), app["up"].get(target), f"/rpc/{app['epoch']}"
        if url is None:
            return Resp(502, "upstream missing", "text/plain")
        app["busy"][url] += 1
        try:
            async with app["http"].post(url + path, data=raw, headers={"X-Internal-Auth": sign(keys[target], "POST", path, raw, time.time())}) as r:
                if r.status == 409:
                    app["active"] = False                       # someone newer is in charge
                    return Resp(503, "not active", "text/plain")
                if r.status != 200:
                    return Resp(502, "upstream error", "text/plain")
                return Resp(**await r.json())
        except (ClientError, TimeoutError):
            return Resp(502, "upstream unavailable", "text/plain")
        finally:
            app["busy"][url] -= 1

    async def push(sessions=None):
        """Returns True if the passive funnel took it."""
        if peer and app["active"]:
            try:
                return 200 == (await signed_post(app["http"], keys["control"], peer + "/_control/sync", {"epoch": app["epoch"], "state": export(gate, sessions)}))[0]
            except (ClientError, TimeoutError, OSError):
                pass                                            # the passive one is away. The operator reports that.

    async def front(r: web.Request):
        port = r.transport.get_extra_info("sockname")[1] if r.transport else None
        if r.path.startswith(INTERNAL) and port != public_port:
            return await control(r)
        if not app["active"]:
            return down()
        size, r._client_max_size = r.content_length or 0, MAX_BODY       # also holds for a body that hides its length
        if size > MAX_BODY:
            return web.Response(status=413)
        req = await read_request(r)
        seen = app["dropped"] + len(gate.ledger.events)
        gen, ans = gate.handle(req), None
        while True:
            try:
                target, q = gen.send(ans)
            except StopIteration as done:
                resp = done.value
                break
            ans = await call(target, q)
        if not app["active"]:
            return down()
        # Decisions and new cookies reach the passive funnel before the client hears of them, so a failover cannot
        # hand a diverted session back to production.
        ids = {e.get("session") for e in gate.ledger.events[max(0, seen - app["dropped"]):]}
        if len(gate.ledger.events) > keep_events:                   # the file keeps everything, memory does not
            n = len(gate.ledger.events) - keep_events // 2
            del gate.ledger.events[:n]
            app["dropped"] += n
        s = gate.lookup(resp.set_cookies.get("sid"))[0]
        touched = {x.id: x for x in [s, *(gate.sessions.get(i) for i in ids), *(k for k in gate.keyless.values() if ids and k.id in ids)] if x}
        if touched and peer:
            await push(list(touched.values()))
        out = web.Response(status=resp.status, text=resp.body, content_type=resp.ctype, headers=resp.headers)
        for k, v in resp.set_cookies.items():
            out.set_cookie(k, v, httponly=True, samesite="Strict", path="/")
        return out

    async def control(r):
        if r.path == "/_health":
            return web.json_response({"active": app["active"], "epoch": app["epoch"]}, status=200)
        if r.path == "/_health/active":
            return web.Response(text="active") if app["active"] else down()
        raw, now = await r.read(), time.time()
        k = keys["tripwire" if r.path == "/_control/tripwire" else "control"]
        if r.method != "POST" or not verify(k, "POST", r.path, raw, r.headers.get("X-Internal-Auth"), now):
            return web.Response(status=403)
        d = json.loads(raw)
        app["nonces"] = {n: t for n, t in app["nonces"].items() if t > now - 60}
        if d.get("nonce") in app["nonces"]:
            return web.Response(status=409, text="replayed")
        app["nonces"][d.get("nonce")] = now
        what = r.path.rsplit("/", 1)[1]
        if what == "promote":
            if d["epoch"] <= app["epoch"]:
                return web.Response(status=409, text="old epoch")
            app["epoch"], app["active"] = d["epoch"], True
            for t in ("prod", "decoy", "lawyer"):               # tell every upstream, so the old funnel is shut out at once
                if t in app["up"]:
                    await call(t, Req("RPC", "/close", body={"session": ""}) if t == "lawyer" else Req("GET", "/help"))
        elif what == "sync":
            if app["active"] or d["epoch"] < app["epoch"]:
                return web.Response(status=409, text="old epoch")
            app["epoch"] = d["epoch"]
            load(gate, d["state"])
        elif what == "point":
            app["up"][d["name"]] = d["url"]
        elif what == "tripwire":
            gate.tripwire_addr(d["addr"])
        elif what == "inflight":
            return web.json_response({"count": app["busy"][d["url"]]})
        else:
            return web.Response(status=404)
        return web.json_response({"ok": True})

    async def background(app):
        app["http"] = ClientSession(timeout=ClientTimeout(total=10))

        async def loop():
            whole, last, n = True, 0.0, 0
            while True:
                await asyncio.sleep(sync_every)
                now, n = time.time(), n + 1
                # Only what changed, so that a flood of sessions cannot keep the funnel busy copying. The whole state goes
                # over when the passive funnel was away, and every now and then.
                took = await push(None if whole or n % 120 == 0 else [s for s in [*gate.sessions.values(), *gate.keyless.values()] if s.last >= last])
                whole, last = not took, now - 1 if took else last
        t = asyncio.create_task(loop()) if peer else None
        yield
        if t:
            t.cancel()
        await app["http"].close()
    app.cleanup_ctx.append(background)
    app.router.add_route("*", "/{p:.*}", front)
    return app


async def run():
    from app.server import key_from_env
    env, params = os.environ, from_env()
    pub, ctl = int(env.get("PORT", 8000)), int(env.get("CONTROL_PORT", 8100))
    app = make_funnel({n: key_from_env(f"KEY_{n.upper()}") for n in KEY_NAMES}, {"prod": env.get("APP_URL"), "decoy": env["DECOY_URL"], "lawyer": env["LAWYER_URL"]}, params,
                      Ledger(env.get("MTD_LEDGER")), env.get("ACTIVE", "0") == "1", int(env.get("EPOCH", 0)), env.get("PEER_URL"), public_port=pub)
    r = web.AppRunner(app)
    await r.setup()
    for port in (pub, ctl):
        await web.TCPSite(r, "0.0.0.0", port).start()
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(run())
