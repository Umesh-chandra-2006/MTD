import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import pytest_asyncio
from aiohttp import web
from src.common.config import Params


class HttpStack:
    pass


async def _serve(app):
    r = web.AppRunner(app)
    await r.setup()
    site = web.TCPSite(r, "127.0.0.1", 0)
    await site.start()
    return r, f"http://127.0.0.1:{r.addresses[0][1]}"


@pytest_asyncio.fixture
async def http_stack():
    from app.server import make_app
    from app.shop import Shop
    from src.lawyer.lawyer import Lawyer
    from src.decoy.server import make_decoy
    from src.funnel.server import make_funnel
    key = b"test-key-test-key-test-key-test-"
    h = HttpStack()
    h.shop = Shop(seed=1)
    ra, h.app_url = await _serve(make_app(h.shop, key))
    rd, h.decoy_url = await _serve(make_decoy(key))
    params = Params()
    rl, lawyer_url = await _serve(make_app(Lawyer(params), key))
    fapp = make_funnel(key, {"prod": h.app_url, "decoy": h.decoy_url, "lawyer": lawyer_url}, params)
    rf, h.url = await _serve(fapp)
    h.gate = fapp["gate"]
    yield h
    for r in (rf, rl, rd, ra):
        await r.cleanup()


@pytest_asyncio.fixture
async def serve():
    """Starts servers on free loopback ports and stops them after the test."""
    rs = []

    async def start(app):
        r, url = await _serve(app)
        rs.append(r)
        return r, url
    yield start
    for r in reversed(rs):
        await r.cleanup()
