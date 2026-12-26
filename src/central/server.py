"""Central over HTTP. Approval is a command run by a person inside the pod, not a network call."""
import json, os, time
from aiohttp import web
from src.central.central import Central
from src.common.auth import verify


def make_central(key, central=None):
    c = central or Central(key, time.time)

    async def handle(r):
        raw = await r.read()
        if not verify(key, r.method, r.path, raw, r.headers.get("X-Internal-Auth"), time.time()):
            return web.Response(status=403)
        if r.path == "/token":
            return web.json_response({"token": c.token("commander"), "rules": c.rules()})
        if r.path == "/record":
            d = json.loads(raw)
            c.record(d["id"], d["pattern"])
            return web.json_response({"waiting_for_review": True})
        return web.Response(status=404)
    a = web.Application()
    a.router.add_get("/_health", lambda _: _ok())
    a.router.add_post("/{p:.*}", handle)
    return a


async def _ok():
    return web.Response(text="ok")


if __name__ == "__main__":
    from app.server import key_from_env
    web.run_app(make_central(key_from_env()), port=int(os.environ.get("PORT", 8004)))
