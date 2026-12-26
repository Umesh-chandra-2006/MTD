"""Chooses every tunable value from the TUNING traffic only, and writes experiments/configs/frozen.json.

Order: 1 divert threshold, 2 evidence weights, 3 settings of each arm, 4 probation and denial times.
Rule for step 3, the same for every arm: among settings whose the upper 95% bound of wrongful release, over the first diverted
session of each independent attacker, is at most 2% for T4 and for T8 (as H2 is judged), take the
one that recovers most innocent users, then the one with the least time stuck. If no setting meets the limit, take the
one with the lowest wrongful release and mark the arm as not meeting it.
Run: python -m sim.tune
"""
import itertools, json, sys
from collections import Counter, defaultdict
from multiprocessing import Pool
from src.common.config import Params
from src.common.stats import upper95
from src.lawyer.lawyer import buckets
from sim.world import run_world

SEEDS, CAMPAIGNS, LIMIT = range(24), 400, 0.02
OUT = "experiments/configs"


def crowd(a):
    base, upd, seed = a
    return run_world(base, seed, "tune", params_update=upd)[0]


def solo(a):
    """One attacker in a world of its own, so that sessions are independent."""
    base, upd, seed, kind = a
    rows, st, _ = run_world(base, f"solo-{seed}", "tune", n_users=0, attackers={kind: 1}, params_update=upd)
    return rows[0], [e for e in st.ledger.events if e["kind"] in ("offer", "verdict")]


def cases(a):
    base, upd, seed = a
    rows, st, actors = run_world(base, seed, "tune", params_update=upd)
    who = {s: a for a in actors for s in a.sids}
    return [(who[e["session"]].kind, who[e["session"]].innocent, e["kind"], e["session"], e.get("case") or e["evidence"][0])
            for e in st.ledger.events if e["kind"] in ("offer", "verdict") and e["session"] in who]


def evaluate(pool, base, upd):
    rows = [x for r in pool.map(crowd, [(base, upd, s) for s in SEEDS]) for x in r if x["innocent"] and x["diverted"]]
    out = {"innocent_diverted": len(rows), "recovery": sum(x["recovered"] for x in rows) / len(rows),
           "stuck": sum(x["stuck"] for x in rows) / len(rows), "interrupted": sum(x["offered"] for x in rows) / len(rows)}
    for k in ("T4", "T8", "T4r"):
        s = [r for r, _ in pool.map(solo, [(base, upd, i, k) for i in range(CAMPAIGNS)], 10) if r["diverted"]]
        out[k] = sum(x["sessions_released"] for x in s) / sum(x["sessions_diverted"] for x in s)
        out[k + "_upper"] = upper95(sum(x["first_session_released"] for x in s), len(s))
        out[k + "_campaign"] = sum(x["released"] for x in s) / len(s)
    return {k: round(v, 4) for k, v in out.items()}


def strict():
    """E6-strict: the best E6 setting that released no T4 and no T8 at all on tuning data. E5 never releases them, so this
    is the version of E6 that can be compared with E5 at the same wrongful release rate."""
    res = json.load(open("experiments/results/tuning.json"))["E6"]
    best = max((x for x in res if x["T4"] == x["T8"] == 0), key=lambda x: (x["recovery"], -x["stuck"]))
    f = json.load(open(f"{OUT}/frozen.json"))
    f["arms"]["E6-strict"] = {"settings": best["settings"], "meets_limit": True}
    json.dump(f, open(f"{OUT}/frozen.json", "w"), indent=1)
    print("E6-strict", best)


def main():
    log, base = {}, Params()
    with Pool() as pool:
        # 1. Divert threshold: best balance between attacker types caught and innocent users spared.
        rows = []
        for th in (.3, .35, .4, .45, .5, .55, .6):
            r = [x for w in pool.map(crowd, [(base, {"arm": "E2", "divert_threshold": th}, s) for s in SEEDS]) for x in w]
            by = defaultdict(list)
            for x in r:
                by["innocent" if x["innocent"] else x["kind"]].append(x["diverted"])
            m = {k: round(sum(v) / len(v), 4) for k, v in sorted(by.items())}
            caught = sum(v for k, v in m.items() if k != "innocent") / (len(m) - 1)
            rows.append({"threshold": th, **m, "balance": round(caught - m["innocent"], 4)})
        log["threshold"] = rows
        base.divert_threshold = max(rows, key=lambda x: x["balance"])["threshold"]

        # 2. Evidence weights. The lawyer is made unable to decide, so every case is seen as it stands at the ceiling.
        blind = {"arm": "E6", "alpha": 1e-300, "beta": 1e-300}
        seen = [x for w in pool.map(cases, [(base, blind, s) for s in range(100, 180)]) for x in w]
        cat, passed = defaultdict(lambda: defaultdict(Counter)), defaultdict(set)
        for kind, innocent, ev, sid, c in seen:
            who = "benign" if innocent else kind
            if ev == "offer":
                for g, b in buckets(c).items():
                    if g != "stepup":
                        cat[who][g][b] += 1
                cat[who]["stepup"]["offered"] += 1
            elif c["stepup"] == "pass":
                cat[who]["stepup"]["pass"] += 1
        types = [k for k in cat if k not in ("benign", "T4r")]
        table = {}
        for g, old in base.likelihood.items():
            cats = [c for c in old if c != "none" or g != "stepup"]

            def prob(who, c):
                n = cat[who][g]
                if g == "stepup":
                    ok = (n["pass"] + .5) / (n["offered"] + 1)
                    return ok if c == "pass" else 1 - ok
                return (n[c] + .5) / (sum(n.values()) + .5 * len(cats))
            table[g] = {c: [round(prob("benign", c), 5), round(sum(prob(t, c) for t in types) / len(types), 5)] for c in cats}
        table["stepup"]["none"] = [1, 1]
        base.likelihood = table
        log["evidence_counts"] = {w: {g: dict(n) for g, n in v.items()} for w, v in cat.items()}

        # 3. Settings of each arm.
        grids = {"E2": [{}], "E5": [{}],
                 "E3": [{"timeout": t} for t in (5, 15, 30, 60, 120, 300)],
                 "E4": [{"second_after": a, "second_threshold": h} for a, h in itertools.product((5, 15, 30, 60), (.02, .05, .1, .2))],
                 "E6": [{"alpha": a, "beta": b, "behaviour_cap": c} for a, b, c in itertools.product((.005, .02, .05, .1, .2), (.02, .1), (1.0, 2.0))]}
        arms = {}
        for arm, grid in grids.items():
            res = [{"settings": g, **evaluate(pool, base, {"arm": arm, **g})} for g in grid]
            log[arm] = res
            ok = [x for x in res if max(x["T4_upper"], x["T8_upper"]) <= LIMIT]
            best = max(ok, key=lambda x: (x["recovery"], -x["stuck"])) if ok else min(res, key=lambda x: (max(x["T4_upper"], x["T8_upper"]), -x["recovery"]))
            arms[arm] = {"settings": best["settings"], "meets_limit": bool(ok)}
            print(arm, best, "meets limit:", bool(ok), flush=True)

        # 4. Probation long enough to see 95% of released attackers strike, and the shortest denial that costs nothing.
        gaps = []
        for k in ("T4", "T8"):
            for i in range(CAMPAIGNS):
                r, st, act = run_world(base, f"solo-{i}", "tune", n_users=0, attackers={k: 1}, params_update={"arm": "E3", "timeout": 15})
                rel = [e["t"] for e in st.ledger.events if e["kind"] == "verdict" and e["decision"] == "release"]
                gaps += [min(t - x for x in rel if x <= t) for t, _, s in act[0].goals if s == "PROBATION" and any(x <= t for x in rel)]
        gaps.sort()
        q = gaps[int(.95 * (len(gaps) - 1))] if gaps else 60
        base.probation_t = max(60.0, round(3 * q))
        log["probation"] = {"strikes_seen": len(gaps), "p95_seconds": round(q, 2), "chosen_t": base.probation_t, "rule": "three times p95, at least 60"}
        ttl = []
        for t in (120, 300, 900):
            r = [x for w in pool.map(crowd, [(base, {"arm": "E6", **arms["E6"]["settings"], "denied_ttl": t}, s) for s in SEEDS]) for x in w]
            a, d = [x for x in r if not x["innocent"] and x["kind"] != "T4r"], [x for x in r if x["innocent"] and x["diverted"]]
            ttl.append({"denied_ttl": t, "attacker_success": round(sum(x["goals"] > 0 for x in a) / len(a), 4), "innocent_stuck": round(sum(x["stuck"] for x in d) / len(d), 1)})
        low = min(x["attacker_success"] for x in ttl)
        base.denied_ttl = float(next(x["denied_ttl"] for x in ttl if x["attacker_success"] <= low + .02))
        log["denied_ttl"] = ttl
    json.dump(log, open("experiments/results/tuning.json", "w"), indent=1)
    json.dump({"params": base.to_dict(), "arms": {"E0": {"settings": {}}, "E1": {"settings": {}}, **arms}}, open(f"{OUT}/frozen.json", "w"), indent=1)
    strict()
    print("threshold", base.divert_threshold, "probation", log["probation"], "ttl", ttl)


if __name__ == "__main__":
    sys.exit(strict() if sys.argv[1:] == ["strict"] else main())
