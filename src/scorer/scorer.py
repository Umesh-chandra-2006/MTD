"""Turns observed requests into signals, and signals into a score. It never reads a client-declared profile.

Stage one (before login) uses rate, missing pages, payloads and tools.
Stage two adds identity signals: failed logins, many accounts, denied records, unknown device, odd hour.
"""
import re
from collections import deque
from urllib.parse import unquote_plus

PAYLOAD = re.compile(
    r"('|\")\s*(or|and)\s+['\"\d]|union\s+(all\s+)?select|<script|onerror\s*=|\.\./|/etc/passwd|;\s*(cat|ls|id|wget|curl)\b|"
    r"\$\{jndi:|sleep\(\d|drop\s+table|select\s+.+\s+from\s|--\s*$", re.I)
TOOLS = re.compile(r"sqlmap|nikto|nmap|gobuster|dirbuster|masscan|zgrab|scanner|curl/|python-requests", re.I)


def has_payload(req) -> bool:
    texts = [req.path, *map(str, req.query.values()), *(str(v) for k, v in req.body.items() if k != "password")]
    return any(PAYLOAD.search(unquote_plus(unquote_plus(t))) for t in texts)


class Window:
    """Recent facts about one client."""
    __slots__ = ("q", "tool", "login_t", "new_device")

    def __init__(self):
        self.q, self.tool, self.login_t, self.new_device = deque(), False, None, False

    def add(self, t, kind, val=None):
        self.q.append((t, kind, val))

    def trim(self, t, span):
        while self.q and self.q[0][0] < t - span:
            self.q.popleft()


class Scorer:
    def __init__(self, params):
        self.p = params

    def before(self, w: Window, req, t):
        w.add(t, "req")
        if TOOLS.search(req.header("User-Agent")):
            w.tool = True
        if has_payload(req):
            w.add(t, "payload")

    def after(self, w: Window, req, resp, t):
        if resp.status == 404:
            w.add(t, "notfound", req.path)
        elif resp.status == 403:
            w.add(t, "denied", req.path)

    def login(self, w: Window, user, ok, known_device, t):
        w.add(t, "account", user)
        if ok:
            w.login_t, w.new_device = t, not known_device
        else:
            w.add(t, "login_fail")

    def signals(self, w: Window, t, prior=0.0) -> dict:
        w.trim(t, self.p.window)
        n = {"req": 0, "payload": 0, "login_fail": 0}
        sets = {"notfound": set(), "denied": set(), "account": set()}
        for ts, k, v in w.q:
            if k in sets:
                sets[k].add(v)
            elif k != "req" or ts >= t - 10:
                n[k] += 1
        f = self.p.full
        s = {"rate": n["req"] / f["rate"], "notfound": len(sets["notfound"]) / f["notfound"],
             "payload": n["payload"] / f["payload"], "login_fail": n["login_fail"] / f["login_fail"],
             "accounts": max(0, len(sets["account"]) - 1) / f["accounts"], "denied": len(sets["denied"]) / f["denied"],
             "tool": float(w.tool), "prior": prior}
        if w.login_t is not None:                                   # stage two
            s["new_device"] = float(w.new_device)
            s["odd_hour"] = float((t % 86400) / 3600 < 5)
        return {k: round(min(1.0, v), 4) for k, v in s.items() if v}

    def score(self, signals) -> float:
        return round(min(1.0, sum(self.p.weights[k] * v for k, v in signals.items())), 4)
