"""Operator: one per layer. It watches heartbeats and tells the commander. It never decides anything."""
from src.common.schemas import ControlEvent


class Operator:
    def __init__(self, layer, clock, emit, timeout=3.0):
        self.layer, self.clock, self.emit, self.timeout = layer, clock, emit, timeout
        self.last, self.missing = {}, set()

    def beat(self, component):
        self.last[component] = self.clock()
        if component in self.missing:
            self.missing.discard(component)
            self._tell("heartbeat_back", component)

    def forget(self, component):
        """For a component that was stopped on purpose."""
        self.last.pop(component, None)
        self.missing.discard(component)

    def tick(self):
        for c, t in list(self.last.items()):
            if c not in self.missing and self.clock() - t > self.timeout:
                self.missing.add(c)
                self._tell("heartbeat_missed", c)

    def _tell(self, kind, component):
        self.emit(ControlEvent(kind, self.clock(), f"operator-{self.layer}", {"component": component}))
