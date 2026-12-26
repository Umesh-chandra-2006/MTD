"""Investigator: reads the event log after an incident and says breach, crash or inconclusive. It changes nothing and has
a time budget. When unsure it says so."""
import json, time
from src.common.ledger import check_chain

BREACH = {"pod_breach", "tripwire", "lock"}


def investigate(path, component, t, window=60.0, budget=5.0):
    stop, seen = time.monotonic() + budget, []
    if budget <= 0:
        return {"verdict": "inconclusive", "why": "out of time", "events": []}
    if not check_chain(path):
        return {"verdict": "inconclusive", "why": "the log was altered", "events": []}
    with open(path) as f:
        for line in f:
            if time.monotonic() > stop:
                return {"verdict": "inconclusive", "why": "out of time", "events": seen}
            e = json.loads(line)
            if abs(e["t"] - t) <= window and component in (e.get("component"), e.get("instance")):
                seen.append(e)
    kinds = {e["kind"] for e in seen}
    if kinds & BREACH:
        return {"verdict": "breach", "why": "security events about this component", "events": seen}
    if "heartbeat_missed" in kinds:
        return {"verdict": "crash", "why": "stopped answering, with no security event", "events": seen}
    return {"verdict": "inconclusive", "why": "nothing about this component", "events": seen}
