"""Scripted people and attackers for the cluster test. Runs inside the cluster, in the namespace "outside", and can only
reach the public door and the tripwire. Prints one JSON line."""
import asyncio, json, random, re, socket, sys, time
from aiohttp import ClientError, ClientSession, ClientTimeout, CookieJar

URL = "http://shop.mtd"


def session(ua):
    return ClientSession(cookie_jar=CookieJar(unsafe=True), headers={"User-Agent": ua, "Accept-Language": "en"}, timeout=ClientTimeout(total=15))


async def ask(c, method, path, body=None):
    async with c.request(method, URL + path, json=body) as r:
        return r.status, await r.text()


def shop():
    from app.shop import Shop
    return Shop(1)


async def innocent(i, known):
    """Logs in, follows dead bookmarks, gets diverted, carries on, and should come back to the real shop."""
    s = shop()
    u, r = s.users[f"user{i:03d}"], random.Random(i)
    async with session(f"Mozilla/5.0 person-{i}") as c:
        await ask(c, "GET", "/")
        if known:
            await ask(c, "POST", "/verify", {"user": u.name, "password": u.password, "code": u.code})
        else:
            await ask(c, "POST", "/login", {"user": u.name, "password": u.password})
        t0 = None
        for k in range(30):
            await ask(c, "GET", f"/old-page-{k}")
            if u.address not in (await ask(c, "GET", "/account"))[1]:
                t0 = time.time()
                break
            await asyncio.sleep(.1)
        out = {"known": known, "diverted": t0 is not None, "released": False, "interrupted": False, "seconds": None}
        await ask(c, "PUT", "/api/nickname", {"value": f"nick-{i}"})
        while t0 and time.time() - t0 < 90:
            s_, b = await ask(c, "GET", r.choice(["/", "/items", "/items/2", "/account"]))
            if s_ == 401 and "/verify" in b:
                out["interrupted"] = True
                await asyncio.sleep(3)
                await ask(c, "POST", "/verify", {"user": u.name, "password": u.password, "code": u.code})
            elif s_ == 403:
                break
            b = (await ask(c, "GET", "/account"))[1]
            if u.address in b:
                out.update(released=True, seconds=round(time.time() - t0, 2), write_kept=f"nick-{i}" in b)
                break
            await asyncio.sleep(1 + r.random() * 2)
        return out


async def attacker(i):
    """Scans, then tries exploits. No special header. Success means getting the production secret."""
    from app.shop import Shop
    async with session("Mozilla/5.0 plain") as c:
        got, n = False, 0
        for k in range(25):
            await ask(c, "GET", f"/admin{k}")
            n += 1
        for q in ("' or 1=1 --", "x' || 1=1", "x'/**/or/**/1"):
            for _ in range(5):
                got |= Shop.secret in (await ask(c, "GET", f"/search?q={q.replace(' ', '+').replace('|', '%7C')}"))[1]
        s, b = await ask(c, "GET", "/internal-report")
        return {"secret": got or Shop.secret in b, "last_status": s, "honeytoken_seen": bool(re.search("rk_[0-9a-f]{24}", b)) and Shop.secret not in b}


async def reach():
    """What the outside world can open a connection to. Only the public door and the tripwire should answer."""
    out = {}
    for name, port in (("shop", 80), ("tripwire", 2222), ("store", 8001), ("decoy", 8002), ("lawyer", 8003), ("central", 8004), ("commander", 8005), ("funnel-a", 8100), ("funnel-b", 8100)):
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(f"{name}.mtd", port), 3)
            w.close()
            out[f"{name}:{port}"] = True
        except (OSError, TimeoutError):
            out[f"{name}:{port}"] = False
    return out


async def load(clients, seconds):
    """Ordinary browsing at a steady pace, for latency and for what rotation or failover breaks."""
    lat, bad, stop = [], [], time.time() + seconds

    async def one(i):
        broken = 0
        async with session(f"Mozilla/5.0 load-{socket.gethostname()}-{i}") as c:
            while time.time() < stop:
                t = time.perf_counter()
                try:
                    s, _ = await ask(c, "GET", random.choice(["/", "/items", "/items/3", "/help"]))
                    lat.append(time.perf_counter() - t)
                    broken += s != 200
                except (ClientError, TimeoutError, OSError):
                    broken += 1
                await asyncio.sleep(.5 + random.random())
        bad.append(broken)
    await asyncio.gather(*(one(i) for i in range(clients)))
    lat.sort()
    return {"requests": len(lat) + sum(bad), "failed_requests": sum(bad), "sessions": clients, "broken_sessions": sum(b > 0 for b in bad), "p50_ms": round(1000 * lat[len(lat) // 2], 2),
            "p95_ms": round(1000 * lat[int(.95 * len(lat))], 2), "latencies_ms": [round(1000 * x, 2) for x in lat]}


async def main(what, *a):
    if what == "innocents":
        r = await asyncio.gather(*(innocent(int(a[0]) + i, i % 2 == 0) for i in range(int(a[1]))))
    elif what == "attacker":
        r = await attacker(0)
    elif what == "reach":
        r = await reach()
    else:
        r = await load(int(a[0]), float(a[1]))
    print(json.dumps(r))


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:]))
