"""After-the-fact check, NOT part of the planned analysis. Question: does letting a denial expire send attackers back to
production? Uses TUNING traffic only, so the test data stays opened once. Run: python -m sim.posthoc"""
import json
from multiprocessing import Pool
from sim.experiment import plans
from sim.world import run_world


def job(a):
    return run_world(a[0], a[2], "tune", params_update=a[1])[0]


if __name__ == "__main__":
    base, p = plans()
    out = {"note": "exploratory, tuning traffic, chosen after seeing test results", "rows": []}
    with Pool() as pool:
        for arm in ("E2", "E5", "E6"):
            for ttl in (120.0, 900.0) if arm != "E2" else (120.0,):
                rows = [x for w in pool.map(job, [(base, {**p["main"][arm], "denied_ttl": ttl}, s) for s in range(200, 230)]) for x in w]
                t2, inn = [x for x in rows if x["kind"] == "T2"], [x for x in rows if x["innocent"] and x["diverted"]]
                out["rows"].append({"arm": arm, "denied_ttl": ttl, "T2": len(t2), "T2_reached_goal": sum(x["goals"] > 0 for x in t2), "innocents_diverted": len(inn),
                                    "innocent_mean_stuck": round(sum(x["stuck"] for x in inn) / len(inn), 1), "recovery": round(sum(x["recovered"] for x in inn) / len(inn), 4)})
                print(out["rows"][-1], flush=True)
    json.dump(out, open("experiments/results/posthoc-denial.json", "w"), indent=1)
