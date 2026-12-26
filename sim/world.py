"""Builds one simulated world, runs it, and measures what happened to each actor."""
import importlib, random
from sim.stack import Stack
from src.common.config import Params
from traffic.common import play, HORIZON


def measure(a, events) -> dict:
    """Facts about one actor. `events` maps session id to its ledger events."""
    mine = sorted((e for s in a.sids for e in events.get(s, ())), key=lambda e: e["t"])
    div = [e for e in mine if e["kind"] == "divert"]
    rel = [e for e in mine if e["kind"] == "verdict" and e["decision"] == "release"]
    end = a.start + HORIZON
    out = {"kind": a.kind, "innocent": a.innocent, "requests": len(a.log), "diverted": bool(div), "sessions_diverted": len({e["session"] for e in div}),
           "sessions_released": len({e["session"] for e in rel}), "released": bool(rel), "offered": any(e["kind"] == "offer" for e in mine),
           "first_session_released": bool(div and rel and any(e["session"] == div[0]["session"] for e in rel)),
           "goals": len(a.goals), "goals_after_release": sum(st in ("PROBATION", "CLEARED") for _, _, st in a.goals),
           "goals_after_clear": sum(st == "CLEARED" for _, _, st in a.goals), "goal_kinds": sorted({k for _, k, _ in a.goals})}
    if div:
        t0, stuck, since = div[0]["t"], 0.0, div[0]["t"]
        back = None
        for t, where, _ in a.log:
            if t < t0:
                continue
            if where == "prod" and t > t0:
                if since is not None:
                    stuck += t - since
                    since = None
                back = back if back is not None else t
            elif where in ("decoy", "offer", "closed") and since is None:
                since = t
        if since is not None:
            stuck += max(0, end - since)
        out["stuck"], out["window"] = round(stuck, 3), round(end - t0, 3)
        released_ids = {e["session"]: e["t"] for e in rel}
        out["time_to_release"] = round(rel[0]["t"] - t0, 3) if rel else None
        d_ids = {e["session"] for e in div}
        # Production answers after a diversion, in a session that was not released: a way round the decoy.
        out["escaped"] = any(w == "prod" and t > t0 and s not in released_ids and s not in d_ids for t, w, s in a.log)
        out["recovered"] = bool(rel) and back is not None
    return out


def run_world(params, seed, split, n_users=60, attackers=None, t0=None, params_update=None):
    """`split` is "tune" or "test". `attackers` maps a type to a count; the default is two of each."""
    r = random.Random(f"{split}-{seed}")
    p = Params(**{**params.to_dict(), **(params_update or {})})
    st = Stack(p, seed=f"{split}-{seed}")
    if t0 is not None:
        st.clock.t = t0
    U, A = importlib.import_module(f"traffic.users.{split}"), importlib.import_module(f"traffic.attackers.{split}")
    actors, starts = [], []
    offices = [(f"203.0.113.{i}", ua, "en") for i, ua in enumerate(("Mozilla/5.0 (Windows NT 10.0) Chrome/150",) * 2)]
    for i in range(n_users):
        ar = random.Random(f"{split}-{seed}-u{i}")
        who = ar.choice(U.KINDS)
        k = dict(zip(("addr", "ua", "lang"), ar.choice(offices))) if ar.random() < .15 else {}     # some people share an office address
        actors.append(who(st, ar, f"u{i}", **k))
        starts.append(r.uniform(0, 300))
    for cls in A.KINDS:
        for i in range(2 if attackers is None else attackers.get(cls.kind, 0)):
            ar = random.Random(f"{split}-{seed}-{cls.kind}{i}")
            k = dict(zip(("addr", "ua", "lang"), offices[0])) if n_users and ar.random() < .15 else {}         # T6: an attacker inside the office
            actors.append(cls(st, ar, f"{cls.kind}-{i}", **k))
            starts.append(r.uniform(0, 300))
    play(st, actors, starts)
    ev = {}
    for e in st.ledger.events:
        if "session" in e:
            ev.setdefault(e["session"], []).append(e)
    rows = [{"seed": seed, "actor": a.name, **measure(a, ev)} for a in actors]
    return rows, st, actors
