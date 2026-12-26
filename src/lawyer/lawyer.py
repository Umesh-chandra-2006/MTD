"""The lawyer: decides whether a diverted session goes back to production.

It keeps no session data. The gateway sends the whole case each time and gets one of four answers:
  watch    keep the session in the decoy and keep looking
  offer    ask for a step-up check, once
  release  return the session to production, on probation
  deny     stop

The experiment arms E2 to E6 share this one entry point, so they differ only in the rule and in nothing else.
"""
import json, math
from app.rules import js

# Signs of an attack. Whatever the tuning data suggests, these never count in favour of release.
BAD_SIGNS = {("behaviour", "odd"), ("behaviour", "odd_many"), ("behaviour", "probe"), ("behaviour", "probe_many"), ("bait", "yes"),
             ("identity", "fails"), ("identity", "many"), ("stepup", "fail")}


def buckets(c) -> dict:
    """Sorts raw counts into one category per evidence group. Each group counts once, however long the session is."""
    if c["probe"]:
        b = "probe_many" if c["probe"] >= 3 else "probe"
    elif c["odd"]:
        b = "odd_many" if c["odd"] >= 3 else "odd"
    else:
        b = "task_many" if c["task"] >= 5 else "task" if c["task"] else "none"
    return {"behaviour": b, "bait": "yes" if c["bait"] else "no", "identity": c["identity"], "stepup": c["stepup"]}


class Lawyer:
    def __init__(self, params):
        self.p, self.cases = params, {}

    @property
    def upper(self):
        return math.log((1 - self.p.beta) / self.p.alpha)

    @property
    def lower(self):
        return math.log(self.p.beta / (1 - self.p.alpha))

    # Bounded queue --------------------------------------------------------------------------------------------
    def admit(self, session, group, now) -> bool:
        """Takes a case if there is room. When full the caller offers a step-up instead. Load never causes a release."""
        if session in self.cases:
            self.cases[session] = (group, now)
            return True
        if len(self.cases) >= self.p.queue_max:
            old = now - self.p.queue_idle
            self.cases = {k: v for k, v in self.cases.items() if v[1] > old}
        if len(self.cases) >= self.p.queue_max or sum(g == group for g, _ in self.cases.values()) >= self.p.queue_group_max:
            return False
        self.cases[session] = (group, now)
        return True

    # Evidence -------------------------------------------------------------------------------------------------
    def evidence(self, case) -> dict:
        out = {}
        for g, cat in buckets(case).items():
            if g in self.p.ablate:
                continue
            b, a = self.p.likelihood[g][cat]
            out[g] = math.log(b / a)
            if (g, cat) in BAD_SIGNS:
                out[g] = min(0.0, out[g])
        # Good behaviour and the absence of bait contact are both easy to fake, so they share one cap.
        soft = max(0, out.get("behaviour", 0)) + max(0, out.get("bait", 0))
        if soft > self.p.behaviour_cap:
            for g in ("behaviour", "bait"):
                if out.get(g, 0) > 0:
                    out[g] *= self.p.behaviour_cap / soft
        return {k: round(v, 4) for k, v in out.items()}

    def decide(self, c, now):
        """Returns (decision, reasons, llr)."""
        p, arm = self.p, self.p.arm
        if arm == "E2":
            return "watch", ["no release in this arm"], {}
        if arm == "E3":
            return ("release", ["timeout"], {}) if c["elapsed"] >= p.timeout else ("watch", [], {})
        if arm == "E4":
            ok = c["elapsed"] >= p.second_after and c["score"] <= p.second_threshold
            return ("release", ["score below second threshold"], {}) if ok else ("watch", [], {})
        if arm == "E5":
            return {"pass": ("release", ["step-up passed"], {}), "fail": ("deny", ["step-up failed"], {})}.get(c["stepup"], ("offer", ["step-up"], {}))
        admitted = self.admit(c["session"], c["group"], now)
        llr = self.evidence(c)
        total = sum(llr.values())
        if c["stepup"] == "fail":
            return "deny", ["step-up failed or ignored"], llr
        if total <= self.lower:
            return "deny", ["evidence points to an attacker"], llr
        hard = c["stepup"] == "pass" or c["identity"] == "known"
        if total >= self.upper and hard:
            return "release", ["evidence points to an innocent user", "step-up passed" if c["stepup"] == "pass" else "known device"], llr
        if c["stepup"] == "pass":
            return "deny", ["step-up passed but the other evidence is too weak"], llr
        if not self.p.stepup:
            return ("deny", ["ceiling reached"], llr) if c["elapsed"] >= p.ceiling else ("watch", [], llr)
        if not admitted:
            return "offer", ["queue full"], llr
        if c["elapsed"] >= p.ceiling:
            return "offer", ["ceiling reached"], llr
        return "watch", [], llr

    # Signed internal calls --------------------------------------------------------------------------------------
    def handle(self, q):
        if q.path == "/close":
            self.cases.pop(q.body["session"], None)
            return js({})
        d, why, llr = self.decide(q.body["case"], q.body["now"])
        if d in ("release", "deny"):
            self.cases.pop(q.body["case"]["session"], None)
        return js({"decision": d, "reasons": why, "llr": llr})
