"""Turns raw simulation rows into experiments/results/summary.json. Written before any test result existed.

Run: python -m sim.analyse
Innocent metrics: pooled over seeds, with a 95% interval from resampling whole seeds.
Wrongful release: exact one-sided 95% bound over the first diverted session of each independent attacker.
H1 and H3: paired by seed, with Holm correction across the three rivals in H3.
"""
import glob, gzip, json, os, random
from collections import defaultdict
from src.common.stats import upper95

RESULTS, BOOT, LIMIT = "experiments/results/sim", 5000, 0.02


def load(name):
    with gzip.open(f"{RESULTS}/{name}.jsonl.gz", "rt") as f:
        return [json.loads(x) for x in f]


def per_seed(rows, num, den=lambda x: 1):
    out = defaultdict(lambda: [0.0, 0.0])
    for x in rows:
        out[x["seed"]][0] += num(x)
        out[x["seed"]][1] += den(x)
    return out


def ratio(t, seeds):
    a, b = sum(t[s][0] for s in seeds), sum(t[s][1] for s in seeds)
    return a / b if b else float("nan")


def draws(n, seeds):
    r = random.Random(20261226)
    return [r.choices(seeds, k=len(seeds)) for _ in range(n)]


def interval(t, ds):
    v = sorted(ratio(t, d) for d in ds)
    return [round(v[int(.025 * len(v))], 4), round(v[int(.975 * len(v)) - 1], 4)]


def paired(a, b, seeds, ds):
    """Difference a - b, its interval, and a two-sided bootstrap p-value."""
    v = sorted(ratio(a, d) - ratio(b, d) for d in ds)
    low = min(sum(x <= 0 for x in v), sum(x >= 0 for x in v))
    return {"difference": round(ratio(a, seeds) - ratio(b, seeds), 4), "ci95": [round(v[int(.025 * len(v))], 4), round(v[int(.975 * len(v)) - 1], 4)],
            "p": round(min(1.0, 2 * (low + 1) / (len(v) + 1)), 5)}


def quantile(v, q):
    v = sorted(v)
    return round(v[min(len(v) - 1, int(q * len(v)))], 2) if v else None


def describe(name, ds, seeds):
    rows = load(name)
    crowd = [x for x in rows if x["mode"] == "crowd"]
    inn = [x for x in crowd if x["innocent"]]
    hit = [x for x in inn if x["diverted"]]
    t = {"wrongful_diversion": per_seed(inn, lambda x: x["diverted"])}
    if hit:
        t |= {"recovery": per_seed(hit, lambda x: x["recovered"]), "interruption": per_seed(hit, lambda x: x["offered"]),
              "stuck_share": per_seed(hit, lambda x: x["stuck"], lambda x: x["window"]), "stuck_seconds": per_seed(hit, lambda x: x["stuck"])}
    out = {k: {"value": round(ratio(v, seeds), 4), "ci95": interval(v, ds)} for k, v in t.items()}
    out["innocents"], out["innocents_diverted"] = len(inn), len(hit)
    ttr = [x["time_to_release"] for x in hit if x["time_to_release"] is not None]
    out["time_to_release_median"], out["time_to_release_p95"] = quantile(ttr, .5), quantile(ttr, .95)
    out["by_innocent_kind"] = {k: {"n": len(v), "diverted": sum(x["diverted"] for x in v), "recovered": sum(bool(x.get("recovered")) for x in v), "interrupted": sum(x["offered"] for x in v)}
                               for k, v in sorted(group(inn).items())}
    out["attackers_in_crowd"] = {k: {"n": len(v), "diverted": sum(x["diverted"] for x in v), "reached_goal": sum(x["goals"] > 0 for x in v), "escaped": sum(bool(x.get("escaped")) for x in v)}
                                 for k, v in sorted(group([x for x in crowd if not x["innocent"]]).items())}
    out["wrongful_release"] = {}
    for k in ("T4", "T8", "T4r"):
        s = [x for x in rows if x["mode"] == k]
        d = [x for x in s if x["diverted"]]
        first, sess, camp = sum(x["first_session_released"] for x in d), sum(x["sessions_released"] for x in d), sum(x["released"] for x in d)
        out["wrongful_release"][k] = {"attackers": len(s), "diverted": len(d), "first_session_released": first, "rate": round(first / len(d), 4) if d else None,
                                      "upper95": round(upper95(first, len(d)), 4) if d else None, "sessions": sum(x["sessions_diverted"] for x in d), "sessions_released": sess,
                                      "campaigns_released": camp, "campaign_rate": round(camp / len(d), 4) if d else None, "escaped": sum(x["escaped"] for x in d),
                                      "reached_goal": sum(x["goals"] > 0 for x in s), "goal_after_release": sum(x["goals_after_release"] > 0 for x in s), "goal_after_clear": sum(x["goals_after_clear"] > 0 for x in s)}
    return out, t


def group(rows):
    g = defaultdict(list)
    for x in rows:
        g[x["kind"]].append(x)
    return g


def worst(a):
    """The larger of the T4 and T8 rates. This is what "the same wrongful release rate" compares."""
    w = a["wrongful_release"]
    return max(w["T4"]["rate"] or 0, w["T8"]["rate"] or 0)


def main():
    names = sorted(os.path.basename(p)[:-9] for p in glob.glob(f"{RESULTS}/*.jsonl.gz"))
    seeds = list(range(30))
    ds = draws(BOOT, seeds)
    arms, tables = {}, {}
    for n in names:
        arms[n], tables[n] = describe(n, ds, seeds)
    h = {}
    e6 = tables["E6"]
    h["H1"] = {r: {"stuck_seconds": paired(e6["stuck_seconds"], tables[r]["stuck_seconds"], seeds, ds),
                   "reduction": round(1 - ratio(e6["stuck_seconds"], seeds) / ratio(tables[r]["stuck_seconds"], seeds), 4)} for r in ("E2", "E3", "E5")}
    h["H1"]["supported"] = h["H1"]["E2"]["reduction"] >= .5
    h["H2"] = {k: {"upper95": arms["E6"]["wrongful_release"][k]["upper95"], "limit": LIMIT} for k in ("T4", "T8", "T4r")}
    h["H2"]["supported"] = all(h["H2"][k]["upper95"] <= LIMIT for k in ("T4", "T8"))
    # H3. A fair win needs a wrongful release rate no higher than the rival's. E5 is compared with E6-strict, which was
    # chosen on tuning data for that purpose. E3 and E4 are compared with E6. "matched" says if the condition held on test data.
    h["H3"] = {}
    for r, ours in (("E3", "E6"), ("E4", "E6"), ("E5", "E6-strict")):
        h["H3"][r] = {"ours": ours, "our_rate": worst(arms[ours]), "rival_rate": worst(arms[r]), "matched": worst(arms[ours]) <= worst(arms[r]),
                      "recovery": paired(tables[ours]["recovery"], tables[r]["recovery"], seeds, ds),
                      "interruption": paired(tables[ours]["interruption"], tables[r]["interruption"], seeds, ds),
                      "stuck_seconds": paired(tables[ours]["stuck_seconds"], tables[r]["stuck_seconds"], seeds, ds)}
    tests = sorted((v["recovery"]["p"], k) for k, v in h["H3"].items())
    prev = 0
    for i, (p, k) in enumerate(tests):
        prev = max(prev, min(1.0, p * (3 - i)))
        h["H3"][k]["p_holm"] = round(prev, 5)
    h["H3"]["supported"] = all(v["matched"] and v["recovery"]["difference"] > 0 and v["p_holm"] < .05 for k, v in h["H3"].items())
    json.dump({"arms": arms, "hypotheses": h}, open("experiments/results/summary.json", "w"), indent=1)
    print(json.dumps(h, indent=1))


if __name__ == "__main__":
    main()
