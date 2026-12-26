"""Signed control calls to a funnel, and the commander's view of one."""
import json, secrets, time
from aiohttp import ClientError
from src.common.auth import sign


async def signed_post(http, key, url, body):
    from urllib.parse import urlsplit
    raw = json.dumps({**body, "nonce": secrets.token_hex(8)}).encode()
    async with http.post(url, data=raw, headers={"X-Internal-Auth": sign(key, "POST", urlsplit(url).path, raw, time.time())}) as r:
        return r.status, (await r.json() if r.content_type == "application/json" else await r.text())


class FunnelClient:
    def __init__(self, http, key, url):
        self.http, self.key, self.url = http, key, url

    async def _call(self, what, body):
        try:
            return await signed_post(self.http, self.key, f"{self.url}/_control/{what}", body)
        except (ClientError, TimeoutError, OSError):
            return 0, None

    async def status(self):
        try:
            async with self.http.get(self.url + "/_health") as r:
                return await r.json() if r.status == 200 else None
        except (ClientError, TimeoutError, OSError):
            return None

    async def point(self, url):
        return (await self._call("point", {"name": "prod", "url": url}))[0] == 200

    async def promote(self, epoch):
        return (await self._call("promote", {"epoch": epoch}))[0] == 200

    async def in_flight(self, url):
        s, d = await self._call("inflight", {"url": url})
        return d["count"] if s == 200 else 0
