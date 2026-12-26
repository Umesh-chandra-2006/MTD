"""Rotator: decides when the app tier moves. The commander does the moving."""
import asyncio, random


class Rotator:
    def __init__(self, period=300.0, jitter=0.3, rng=None):
        self.period, self.jitter, self.r = period, jitter, rng or random.SystemRandom()

    def next_delay(self):
        """Random, so that an attacker cannot plan around the next move."""
        return self.period * self.r.uniform(1 - self.jitter, 1 + self.jitter)

    async def run(self, commander):
        while True:
            await asyncio.sleep(self.next_delay())
            await commander.rotate("timer")
