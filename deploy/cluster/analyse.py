"""Summarises the cluster runs in experiments/results/cluster into experiments/results/cluster-summary.json.
Run: python -m deploy.cluster.analyse"""
import glob, json, statistics as st
from src.common.stats import upper95


def main():
    files = sorted(glob.glob("experiments/results/cluster/results-*.json"))
    runs = [json.load(open(f)) for f in files]
    med = lambda v: round(st.median(v), 2)
    rot = [r["rotation"] for r in runs]
    inn = [x for r in runs for x in r["innocents"]]
    rel = [x["seconds"] for x in inn if x["released"]]
    lat = {a: {q: [r[f"latency_{a}"][q] for r in runs] for q in ("p50_ms", "p95_ms")} for a in ("E0", "E6")}
    broken, sessions = sum(r["broken_sessions"] for r in rot), sum(r["sessions"] for r in rot)
    out = {"files": files, "repeats": len(runs), "checks_failed": [k for r in runs for k, c in r["checks"].items() if not c["pass"]], "checks_per_run": len(runs[0]["checks"]),
           "rotation": {"rotations": sum(r["rotations"] for r in rot), "peak_wave": max(r["peak_wave"] for r in rot), "sessions": sessions, "broken_sessions": broken, "broken_rate": round(broken / sessions, 4),
                        "broken_upper95": round(upper95(broken, sessions), 4), "requests": sum(r["requests"] for r in rot), "failed_requests": sum(r["failed_requests"] for r in rot)},
           "failover": {"sessions": sum(r["failover"]["sessions"] for r in runs), "sessions_with_a_failed_request": sum(r["failover"]["broken_sessions"] for r in runs), "seconds": [r["failover"]["seconds"] for r in runs], "median_seconds": med([r["failover"]["seconds"] for r in runs]), "requests": sum(r["failover"]["requests"] for r in runs), "failed_requests": sum(r["failover"]["failed_requests"] for r in runs)},
           "breach_to_move_seconds": [r.get("breach_to_move_seconds") for r in runs], "falco_false_alarms": sum(r["falco_false_alarms"]["count"] for r in runs),
           "innocents": {"n": len(inn), "diverted": sum(x["diverted"] for x in inn), "released": len(rel), "interrupted": sum(x["interrupted"] for x in inn), "median_seconds": med(rel), "p95_seconds": sorted(rel)[int(.95 * (len(rel) - 1))]},
           "latency": {a: {q: {"runs": v, "median": med(v)} for q, v in d.items()} for a, d in lat.items()},
           "added_latency_ms": {q: {"runs": [round(b - a, 2) for a, b in zip(lat["E0"][q], lat["E6"][q])], "median": med([b - a for a, b in zip(lat["E0"][q], lat["E6"][q])])} for q in ("p50_ms", "p95_ms")}}
    out["H4"] = {"limit": .01, "broken_rate": out["rotation"]["broken_rate"], "upper95": out["rotation"]["broken_upper95"], "supported_by_rate": out["rotation"]["broken_rate"] <= .01, "supported_by_bound": out["rotation"]["broken_upper95"] <= .01}
    json.dump(out, open("experiments/results/cluster-summary.json", "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
