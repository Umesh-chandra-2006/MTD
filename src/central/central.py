"""Central (minimal): issues short-lived commander tokens and keeps the list of confirmed techniques.

A new rule takes effect only after a person approves it. If Central is down, everything keeps serving with the last
approved rules, and nothing new is accepted.
"""
import hmac
from src.common.auth import mac, token, untoken


def check_token(key, tok, who, now) -> bool:
    v = untoken(key, "central", tok)
    try:
        name, _, until = (v or "").rpartition("|")
        return bool(v) and name == who and now < float(until)
    except ValueError:
        return False


class Central:
    ttl = 600.0

    def __init__(self, key, clock):
        self.key, self.clock, self.down, self.items = key, clock, False, {}

    def token(self, who):
        return token(self.key, "central", f"{who}|{self.clock() + self.ttl:.0f}")

    def record(self, tid, pattern):
        """Anyone inside may suggest a technique. It waits for review."""
        self.items.setdefault(tid, {"pattern": pattern, "approved_by": None})

    def review_code(self, tid):
        """Shown only on the reviewer's console, not over the network."""
        return mac(self.key, "review", tid, self.items[tid]["pattern"])[:12]

    def approve(self, tid, reviewer, code):
        if not hmac.compare_digest(code.encode(), self.review_code(tid).encode()):
            raise PermissionError("a person must approve this with the review code")
        self.items[tid]["approved_by"] = reviewer

    def rules(self):
        return [x["pattern"] for x in self.items.values() if x["approved_by"]]


class CentralClient:
    """What the commander uses. Any failure means None, never an exception that could stop serving."""

    def __init__(self, central):
        self.c = central

    async def fetch(self, who):
        return None if self.c.down else (self.c.token(who), self.c.rules())
