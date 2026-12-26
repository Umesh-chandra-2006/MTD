"""Tier B decoy: a silent listener on an address that no client is ever given. Any connection is reported (B2)."""
import asyncio, os, sys
from aiohttp import ClientSession
from src.funnel.control import FunnelClient


async def serve(port, report, host="0.0.0.0"):
    async def hit(reader, writer):
        addr = writer.get_extra_info("peername")[0]
        writer.close()                          # say nothing
        await report(addr)
    return await asyncio.start_server(hit, host, port)


async def main():
    from app.server import key_from_env
    async with ClientSession() as http:
        funnels = [FunnelClient(http, key_from_env(), u) for u in os.environ["FUNNELS"].split(",")]

        async def report(addr):
            print("tripwire", addr, file=sys.stderr, flush=True)
            for f in funnels:
                await f._call("tripwire", {"addr": addr})
        s = await serve(int(os.environ.get("PORT", 2222)), report)
        await s.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
