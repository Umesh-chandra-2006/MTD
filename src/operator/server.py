"""Runs one operator: asks its components for a sign of life and reports outages to the commander."""
import asyncio, os, time
from aiohttp import ClientError, ClientSession, ClientTimeout
from src.funnel.control import signed_post
from src.operator.operator import Operator


async def main():
    from app.server import key_from_env
    key, commander = key_from_env(), os.environ["COMMANDER_URL"]
    parts = dict(x.split("=", 1) for x in os.environ["WATCH"].split(","))       # name=url
    out = asyncio.Queue()
    op = Operator(os.environ["LAYER"], time.time, out.put_nowait, float(os.environ.get("TIMEOUT", 3)))
    async with ClientSession(timeout=ClientTimeout(total=1)) as http:
        async def watch(name, url):
            op.beat(name)
            while True:
                try:
                    async with http.get(url + "/_health") as r:
                        if r.status == 200:
                            op.beat(name)
                except (ClientError, TimeoutError, OSError):
                    pass
                op.tick()
                await asyncio.sleep(.5)

        async def tell():
            while True:
                e = await out.get()
                while True:
                    try:
                        if (await signed_post(http, key, commander + "/event", e.to_dict()))[0] == 200:
                            break
                    except (ClientError, TimeoutError, OSError):
                        pass
                    await asyncio.sleep(.5)
        await asyncio.gather(tell(), *(watch(n, u) for n, u in parts.items()))


if __name__ == "__main__":
    asyncio.run(main())
