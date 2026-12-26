"""Spinner: starts and stops app instances from a fixed library. Two commands only, SPIN and REST.

It checks the token from Central itself, so a commander that lost its authority cannot start anything.
"""
import secrets
from src.central.central import check_token

LIBRARY = ("app-a", "app-b")                    # tested configurations. Nothing else can be started.


class Refused(Exception):
    pass


class Spinner:
    def __init__(self, key, driver, clock):
        self.key, self.driver, self.clock, self.running = key, driver, clock, {}

    async def spin(self, token, config):
        """SPIN. Returns (name, url). The name and port are random, because they are what an attacker maps."""
        if not check_token(self.key, token, "commander", self.clock()):
            raise Refused("token")
        if config not in LIBRARY:
            raise Refused("unknown configuration")
        name, port = f"app-{secrets.token_hex(4)}", 20000 + secrets.randbelow(10000)
        self.running[name] = None
        try:
            self.running[name] = await self.driver.start(name, config, port)
        except BaseException:
            await self.rest(name)
            raise
        return name, self.running[name]

    async def rest(self, name):
        """REST. Needs no token: stopping one of our own instances must work when Central is down."""
        if name in self.running:
            await self.driver.stop(name)
            self.running.pop(name, None)
