"""The funnel: an L7 reverse proxy that ends every client connection and holds session state."""
import json, os, time
from aiohttp import web, ClientSession, ClientTimeout, ClientError
from src.common.auth import sign
from src.common.config import Params
from src.common.ledger import Ledger
from src.common.web import Req, Resp, to_dict
from src.gateway.gate import Gate

MAX_BODY = 64 * 1024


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


def make_funnel(key, upstreams, params, ledger=None):
    app = web.Application(client_max_size=MAX_BODY)
    app["gate"] = gate = Gate(params, key, ledger or Ledger(), time.time)
    app["up"] = upstreams

    async def call(target, q: Req) -> Resp:
        raw = json.dumps(to_dict(q)).encode()
        path = "/rpc"
        try:
            async with app["http"].post(app["up"][target] + path, data=raw,
                                        headers={"X-Internal-Auth": sign(key, "POST", path, raw, time.time())}) as r:
                if r.status != 200:
                    return Resp(502, "upstream error", "text/plain")
                return Resp(**await r.json())
        except (ClientError, TimeoutError):
            return Resp(502, "upstream unavailable", "text/plain")

    async def front(r: web.Request):
        gen = gate.handle(await read_request(r))
        ans = None
        while True:
            try:
                target, q = gen.send(ans)
            except StopIteration as done:
                resp = done.value
                break
            ans = await call(target, q)
        out = web.Response(status=resp.status, text=resp.body, content_type=resp.ctype, headers=resp.headers)
        for k, v in resp.set_cookies.items():
            out.set_cookie(k, v, httponly=True, samesite="Strict", path="/")
        return out

    async def client(app):
        app["http"] = ClientSession(timeout=ClientTimeout(total=10))
        yield
        await app["http"].close()
    app.cleanup_ctx.append(client)
    app.router.add_route("*", "/{p:.*}", front)
    return app


if __name__ == "__main__":
    from app.server import key_from_env
    p = os.environ.get("MTD_PARAMS")
    web.run_app(make_funnel(key_from_env(), {"prod": os.environ["APP_URL"], "decoy": os.environ["DECOY_URL"], "lawyer": os.environ["LAWYER_URL"]},
                            Params.load(p) if p else Params(), Ledger(os.environ.get("MTD_LEDGER"))), port=int(os.environ.get("PORT", 8000)))
