"""Commander: handles events, keeps the wave of app instances under a hard cap, moves the app tier, and promotes the
passive funnel. Everything that starts an instance runs under one lock, and the cap is checked inside it (finding A11)."""
import asyncio, secrets
from src.common.schemas import ControlEvent
from src.spinner.spinner import LIBRARY, Refused


class Commander:
    def __init__(self, spinner, central, funnels, clock, ledger, cap=3, drain_timeout=10.0, health_tries=20, health_wait=0.05, on_stop=lambda name: None):
        self.spinner, self.central, self.funnels, self.clock, self.ledger = spinner, central, funnels, clock, ledger
        self.cap, self.drain_timeout, self.health_tries, self.health_wait, self.on_stop = cap, drain_timeout, health_tries, health_wait, on_stop
        self.token, self.rules, self.epoch = None, [], 1
        self.active_funnel = next(iter(funnels))
        self.active, self.wave = None, {}            # name -> {"url", "state"}: active, warm or draining
        self.lock = asyncio.Lock()

    # Central --------------------------------------------------------------------------------------------------
    async def refresh(self):
        got = await self.central.fetch("commander")
        if got:
            self.token, self.rules = got

    # Instances ------------------------------------------------------------------------------------------------
    def warm_name(self):
        return next((n for n, x in self.wave.items() if x["state"] == "warm"), None)

    async def _new(self):
        """Starts one instance if the cap allows it and it proves healthy. Call with the lock held."""
        if len(self.wave) >= self.cap:
            self.ledger.append("spin_refused", self.clock(), why="cap", wave=len(self.wave))
            return None
        try:
            name, url = await self.spinner.spin(self.token, secrets.choice(LIBRARY))
        except Refused as e:
            self.ledger.append("spin_refused", self.clock(), why=str(e), wave=len(self.wave))
            return None
        self.wave[name] = {"url": url, "state": "warm"}
        for _ in range(self.health_tries):
            if await self.spinner.driver.healthy(url):
                return name
            await asyncio.sleep(self.health_wait)
        await self._stop(name, "never became healthy")
        return None

    async def _stop(self, name, why):
        await self.spinner.rest(name)
        self.wave.pop(name, None)
        self.on_stop(name)
        self.ledger.append("rest", self.clock(), instance=name, why=why)

    async def start(self):
        await self.refresh()
        async with self.lock:
            await self._activate(await self._new())

    async def warm(self):
        async with self.lock:
            return await self._new()

    async def _activate(self, name):
        if not name:
            return False
        self.active = name
        self.wave[name]["state"] = "active"
        for f in self.funnels.values():
            await f.point(self.wave[name]["url"])
        return True

    async def rotate(self, why, drain=True):
        """Moves the app to a new address and port, lets the old one finish its requests, then stops it. A breached one is
        stopped without waiting."""
        async with self.lock:
            await self.refresh()
            old, name = self.active, self.warm_name() or await self._new()
            if not await self._activate(name):
                return False
            if old in self.wave:
                self.wave[old]["state"] = "draining"
                url, waited = self.wave[old]["url"], 0.0
                while drain and waited < self.drain_timeout and sum([await f.in_flight(url) for f in self.funnels.values()]):
                    await asyncio.sleep(.02)
                    waited += .02
                await self._stop(old, "drained" if waited < self.drain_timeout else "drain timed out")
            self.ledger.append("rotated", self.clock(), instance=name, why=why)
            return True

    # Events ---------------------------------------------------------------------------------------------------
    async def on_event(self, d):
        e = ControlEvent.from_dict(d)
        self.ledger.append(e.kind, self.clock(), source=e.source, **{k: v for k, v in e.detail.items() if k in ("component", "instance", "rule")})
        if e.kind == "heartbeat_missed" and e.detail.get("component") == self.active_funnel:
            await self.failover()
        elif e.kind == "heartbeat_missed" and e.detail.get("component") == self.active:
            await self.rotate("app stopped answering")
        elif e.kind == "pod_breach":
            name = e.detail.get("instance")
            if name == self.active:
                await self.rotate("breach", drain=False)
            elif name in self.wave:
                async with self.lock:
                    if name in self.wave and name != self.active:
                        await self._stop(name, "breach")

    async def remind(self):
        """Tells every funnel the current address again, for one that restarted. Under the lock, so it can never send an
        address that a rotation is just retiring."""
        async with self.lock:
            if self.active in self.wave:
                for f in self.funnels.values():
                    await f.point(self.wave[self.active]["url"])

    async def ensure_funnel(self):
        """Funnels always start passive. Promotes one when none is active, and learns the epoch after a restart of our own."""
        seen = {n: await f.status() for n, f in self.funnels.items()}
        alive = {n: x for n, x in seen.items() if x}
        self.epoch = max([self.epoch, *(x["epoch"] for x in alive.values())])
        active = [n for n, x in alive.items() if x["active"]]
        if active:
            self.active_funnel = max(active, key=lambda n: alive[n]["epoch"])
        elif alive:
            name = max(alive, key=lambda n: alive[n]["epoch"])          # the one with the freshest copy of the state
            self.epoch += 1
            if await self.funnels[name].promote(self.epoch):
                self.active_funnel = name
                self.ledger.append("promoted", self.clock(), component=name, epoch=self.epoch)

    async def failover(self):
        """Needs neither Central nor the spinner, so it works when both are down."""
        old = self.active_funnel
        for name, f in self.funnels.items():
            if name != old:
                self.epoch += 1
                if await f.promote(self.epoch):
                    self.active_funnel = name
                    self.ledger.append("promoted", self.clock(), component=name, epoch=self.epoch)
                    return True
        self.ledger.append("failover_failed", self.clock(), component=old)
        return False
