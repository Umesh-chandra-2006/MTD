"""The app tier that rotates. It holds no data, so it can be moved and stopped freely. The store behind it stays put."""
import asyncio, os, time
from aiohttp import web, ClientSession, ClientError
from app.server import key_from_env
from src.common.auth import sign, verify


def make_front(key, store, delay=0.0):
    async def rpc(r: web.Request):
        raw = await r.read()
        if not verify(key, r.method, r.path, raw, r.headers.get("X-Internal-Auth"), time.time()):
            return web.Response(status=403)
        if delay:
            await asyncio.sleep(delay)
        try:
            async with r.app["http"].post(store + r.path, data=raw, headers={"X-Internal-Auth": sign(key, "POST", r.path, raw, time.time())}) as x:
                return web.Response(status=x.status, body=await x.read(), content_type=x.content_type)
        except ClientError:
            return web.Response(status=502)

    async def health(_):
        return web.Response(text="ok")

    async def client(app):
        app["http"] = ClientSession()
        yield
        await app["http"].close()
    a = web.Application(client_max_size=1024 * 1024)
    a.cleanup_ctx.append(client)
    a.router.add_get("/_health", health)
    a.router.add_post("/{p:.*}", rpc)
    return a


if __name__ == "__main__":
    web.run_app(make_front(key_from_env(), os.environ["STORE_URL"]), port=int(os.environ.get("PORT", 8001)))
