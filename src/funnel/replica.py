"""Copies gateway state from the active funnel to the passive one, as plain JSON. No pickle: loading it can run code."""
from collections import deque
from src.gateway.gate import Session
from src.scorer.scorer import Window


def enc(v):
    if isinstance(v, Window):
        return {"~w": [enc(v.q), v.tool, v.login_t, v.new_device]}
    if isinstance(v, deque):
        return {"~q": [enc(x) for x in v]}
    if isinstance(v, set):
        return {"~s": [enc(x) for x in sorted(v)]}
    if isinstance(v, tuple):
        return {"~t": [enc(x) for x in v]}
    if isinstance(v, list):
        return [enc(x) for x in v]
    if isinstance(v, dict):
        return {"~d": [[enc(k), enc(x)] for k, x in v.items()]}
    return v


def dec(v):
    if isinstance(v, list):
        return [dec(x) for x in v]
    if isinstance(v, dict):
        (k, x), = v.items()
        if k == "~w":
            w = Window()
            w.q, w.tool, w.login_t, w.new_device = dec(x[0]), x[1], x[2], x[3]
            return w
        return {"~q": lambda: deque(map(dec, x)), "~s": lambda: set(map(dec, x)), "~t": lambda: tuple(map(dec, x)), "~d": lambda: {dec(a): dec(b) for a, b in x}}[k]()
    return v


SHARED = ("suspect", "trusted", "releases", "fails", "history")


def export(gate, sessions=None):
    """Everything, or only the given sessions together with the shared tables that decide safety."""
    pick = [*gate.sessions.values(), *gate.keyless.values()] if sessions is None else sessions
    return {"sessions": [enc(s.__dict__) for s in pick], "shared": {k: enc(getattr(gate, k)) for k in SHARED}}


def load(gate, data):
    gate.make_room()
    for d in data["sessions"]:
        s = Session("", "", "", 0)
        s.__dict__.update(dec(d))
        (gate.keyless.__setitem__(s.group, s) if s.keyless else gate.sessions.__setitem__(s.id, s))
        if s.state in ("DIVERTED", "LOCKED", "DENIED"):
            gate.tags[gate.tag(s)] = s
    for k, v in data["shared"].items():
        if k in SHARED:
            setattr(gate, k, dec(v))
