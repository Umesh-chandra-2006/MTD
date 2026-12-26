"""Every tunable value in one place. Tuned values are loaded from a JSON file that G4 freezes and tags."""
import json
from dataclasses import dataclass, field, asdict


@dataclass
class Params:
    # Scorer
    window: float = 60.0
    divert_threshold: float = 0.5
    weights: dict = field(default_factory=lambda: {
        "rate": .35, "notfound": .45, "payload": .6, "login_fail": .4, "accounts": .45,
        "denied": .45, "tool": .15, "new_device": .1, "odd_hour": .05, "prior": .25})
    full: dict = field(default_factory=lambda: {      # value at which a signal reaches 1.0
        "rate": 60, "notfound": 8, "payload": 1, "login_fail": 5, "accounts": 3, "denied": 5})
    # Suspicion memory
    memory: float = 1800.0

    @classmethod
    def load(cls, path):
        return cls(**json.load(open(path)))

    def to_dict(self):
        return asdict(self)
