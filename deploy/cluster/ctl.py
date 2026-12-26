"""Runs inside the commander pod: asks the commander for its state or a rotation, with a signed call."""
import asyncio, json, os, sys
from aiohttp import ClientSession
from src.funnel.control import signed_post


async def main():
    async with ClientSession() as c:
        print(json.dumps((await signed_post(c, os.environ["MTD_KEY"].encode(), f"http://127.0.0.1:8005/{sys.argv[1]}", {}))[1]))

asyncio.run(main())
