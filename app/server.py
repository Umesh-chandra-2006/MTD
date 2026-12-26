"""HTTP wrapper for anything with handle(Req) -> Resp. It accepts only signed calls, and only from the newest funnel."""
import json, os, time
from aiohttp import web
from src.common.auth import verify
from src.common.web import Req, to_dict


def newest(state, path) -> bool:
    """The path is /rpc/<epoch>. An epoch lower than the highest seen comes from a funnel that was replaced."""
    try:
        e = int(path.rsplit("/", 1)[1])
    except ValueError:
        return False
    if e < state["epoch"]:
        return False
    state["epoch"] = e
    return True


def make_app(backend, key):
    state = {"epoch": 0}

    async def rpc(r: web.Request):
        raw = await r.read()
        if not verify(key, r.method, r.path, raw, r.headers.get("X-Internal-Auth"), time.time()):
            return web.Response(status=403)
        if not newest(state, r.path):
            return web.Response(status=409)
        return web.json_response(to_dict(backend.handle(Req(**json.loads(raw)))))

    async def health(_):
        return web.Response(text="ok")
    a = web.Application(client_max_size=1024 * 1024)
    a.router.add_get("/_health", health)
    a.router.add_route("*", "/{p:.*}", rpc)
    return a


def key_from_env(name="MTD_KEY"):
    k = os.environ.get(name, "").encode()
    if len(k) < 32:
        raise SystemExit(f"Set {name} to at least 32 characters")
    return k


if __name__ == "__main__":
    from app.shop import Shop
    web.run_app(make_app(Shop(seed=int(os.environ.get("SHOP_SEED", 1))), key_from_env()), port=int(os.environ.get("PORT", 8001)))
