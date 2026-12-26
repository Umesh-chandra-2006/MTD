"""HTTP wrapper for anything with handle(Req) -> Resp. It accepts only calls signed by the funnel."""
import json, os, time
from aiohttp import web
from src.common.auth import verify
from src.common.web import Req, to_dict


def make_app(backend, key):
    async def rpc(r: web.Request):
        raw = await r.read()
        if not verify(key, r.method, r.path, raw, r.headers.get("X-Internal-Auth"), time.time()):
            return web.Response(status=403)
        return web.json_response(to_dict(backend.handle(Req(**json.loads(raw)))))

    async def health(_):
        return web.Response(text="ok")
    a = web.Application()
    a.router.add_get("/_health", health)
    a.router.add_route("*", "/{p:.*}", rpc)
    return a


def key_from_env():
    k = os.environ.get("MTD_KEY", "").encode()
    if len(k) < 32:
        raise SystemExit("Set MTD_KEY to at least 32 characters")
    return k


if __name__ == "__main__":
    from app.shop import Shop
    web.run_app(make_app(Shop(seed=int(os.environ.get("SHOP_SEED", 1))), key_from_env()), port=int(os.environ.get("PORT", 8001)))
