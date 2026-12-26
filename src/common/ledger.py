"""One append-only event log. Each line carries a hash of the one before it, so edits can be detected."""
import hashlib, json


class Ledger:
    def __init__(self, path=None):
        self.path, self.events, self.prev = path, [], "0" * 16
        self.f = open(path, "a") if path else None

    def append(self, kind, t, **data):
        e = {"kind": kind, "t": round(t, 3), **data}
        if self.f:
            line = json.dumps({**e, "prev": self.prev}, sort_keys=True, default=str)
            self.prev = hashlib.sha256(line.encode()).hexdigest()[:16]
            self.f.write(line + "\n")
            self.f.flush()
        self.events.append(e)
        return e


def check_chain(path) -> bool:
    prev = "0" * 16
    for line in open(path):
        line = line.rstrip("\n")
        if json.loads(line)["prev"] != prev:
            return False
        prev = hashlib.sha256(line.encode()).hexdigest()[:16]
    return True
