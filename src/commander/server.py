"""Runs the commander with the spinner and rotator. Operators and Falco send it signed or token-checked events."""
import asyncio, json, os, time
from aiohttp import ClientError, ClientSession, ClientTimeout, web
from src.commander.commander import Commander
from src.common.auth import verify
from src.common.ledger import Ledger
from src.funnel.control import FunnelClient, signed_post
from src.rotator.rotator import Rotator
from src.spinner.spinner import Spinner


class RemoteCentral:
    def __init__(self, http, key, url):
        self.http, self.key, self.url = http, key, url

    async def fetch(self, who):
        try:
            s, d = await signed_post(self.http, self.key, self.url + "/token", {})
            return (d["token"], d["rules"]) if s == 200 else None
        except (ClientError, TimeoutError, OSError):
            return None


def make_commander(key, driver, funnels, central_url, central_key=None, falco_token=None, period=0.0, cap=3, ledger=None, tick=2.0):
    central_key = central_key or key
    a = web.Application()

    async def life(app):
        http = ClientSession(timeout=ClientTimeout(total=5))
        c = app["c"] = Commander(Spinner(central_key, driver, time.time), RemoteCentral(http, central_key, central_url),
                                 {n: FunnelClient(http, key, u) for n, u in funnels.items()}, time.time, ledger or Ledger(), cap=cap, health_tries=240, health_wait=.25)

        async def begin():
            while not c.active:
                await c.start()
                await asyncio.sleep(min(1, tick))
            while True:                                     # a spare instance is always ready, so a breach can be answered without Central
                await c.remind()
                await c.ensure_funnel()
                await asyncio.sleep(tick)
                if not c.warm_name() and len(c.wave) < c.cap:
                    await c.warm()
        ts = [asyncio.create_task(begin())]
        if period:
            ts.append(asyncio.create_task(Rotator(period).run(c)))
        yield
        for t in ts:
            t.cancel()
        await http.close()

    async def event(r):
        raw = await r.read()
        if not verify(key, "POST", r.path, raw, r.headers.get("X-Internal-Auth"), time.time()):
            return web.Response(status=403)
        d = json.loads(raw)
        d.pop("nonce", None)
        await a["c"].on_event(d)
        return web.json_response({"ok": True})

    async def falco(r):
        """Falco cannot sign calls, so it sends a shared token in the path of its webhook."""
        import hmac
        if not falco_token or not hmac.compare_digest(r.match_info["tok"].encode(), falco_token.encode()):
            return web.Response(status=403)
        d = await r.json()
        pod = (d.get("output_fields") or {}).get("k8s.pod.name")
        if pod:
            await a["c"].on_event({"kind": "pod_breach", "t": time.time(), "source": "falco", "detail": {"instance": pod, "rule": str(d.get("rule"))[:80]}})
        return web.json_response({"ok": True})

    async def state(r):
        raw = await r.read()
        if not verify(key, "POST", r.path, raw, r.headers.get("X-Internal-Auth"), time.time()):
            return web.Response(status=403)
        c = a["c"]
        return web.json_response({"active": c.active, "wave": c.wave, "funnel": c.active_funnel, "epoch": c.epoch, "events": c.ledger.events[-50:]})

    async def rotate(r):
        raw = await r.read()
        if not verify(key, "POST", r.path, raw, r.headers.get("X-Internal-Auth"), time.time()):
            return web.Response(status=403)
        return web.json_response({"ok": await a["c"].rotate("asked")})

    async def health(_):
        return web.Response(text="ok" if a["c"].active else "starting", status=200 if a["c"].active else 503)
    a.cleanup_ctx.append(life)
    a.router.add_get("/_health", health)
    a.router.add_post("/event", event)
    a.router.add_post("/state", state)
    a.router.add_post("/rotate", rotate)
    a.router.add_post("/falco/{tok}", falco)
    return a


if __name__ == "__main__":
    from app.server import key_from_env
    from src.spinner.kube import KubeDriver
    e = os.environ
    web.run_app(make_commander(key_from_env(), KubeDriver(), dict(x.split("=", 1) for x in e["FUNNELS"].split(",")), e["CENTRAL_URL"], key_from_env("KEY_CENTRAL"),
                               e.get("FALCO_TOKEN"), float(e.get("ROTATE_EVERY", 0)), int(e.get("CAP", 3)), Ledger(e.get("MTD_LEDGER"))), port=int(e.get("PORT", 8005)))
