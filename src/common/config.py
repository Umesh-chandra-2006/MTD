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
    sessions_max: int = 100_000
    # Logins, applied in production and in the decoy alike
    login_window: float = 300.0
    login_max_pair: int = 5             # failures per account and client group
    login_max_group: int = 15           # failures per client group
    login_max_account: int = 50         # failures per account, all clients
    # Journal
    journal_max: int = 20
    # Lawyer
    arm: str = "E6"
    alpha: float = 0.02
    beta: float = 0.1
    ceiling: float = 15.0
    stepup: bool = True                 # off only in the ablation
    stepup_limit: float = 60.0
    stepup_tries: int = 3
    behaviour_cap: float = 2.0
    ablate: list = field(default_factory=list)
    queue_max: int = 500
    queue_group_max: int = 20
    queue_idle: float = 120.0
    # P(category | benign), P(category | attacker). Placeholders until G4 replaces them with tuned values.
    likelihood: dict = field(default_factory=lambda: {
        "behaviour": {"none": [.1, .1], "task": [.4, .2], "task_many": [.4, .08], "odd": [.08, .1], "odd_many": [.02, .1],
                      "probe": [.005, .2], "probe_many": [.001, .4]},
        "bait": {"yes": [.005, .3], "no": [.995, .7]},
        "identity": {"none": [.3, .5], "new": [.3, .2], "known": [.35, .03], "fails": [.04, .15], "many": [.01, .12]},
        "stepup": {"none": [1, 1], "pass": [.9, .05], "fail": [.1, .95]}})
    # Simple alternatives E3 and E4
    timeout: float = 15.0
    second_after: float = 5.0
    second_threshold: float = 0.2
    # Release, probation and denial
    release_max: int = 2                # per account in release_window
    release_max_group: int = 10
    release_window: float = 3600.0
    probation_n: int = 20
    probation_t: float = 60.0
    probation_rate: int = 20            # requests per 10 s
    fresh: float = 300.0                # how long a step-up counts as a fresh login
    denied_ttl: float = 900.0
    recovery: bool = False

    @classmethod
    def load(cls, path):
        return cls(**json.load(open(path)))

    def to_dict(self):
        return asdict(self)
