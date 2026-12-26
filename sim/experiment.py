"""Runs the simulated experiment on the TEST traffic and stores one row per actor.

It refuses to run unless the git tag `params-frozen` exists and the code and settings that decide results are identical to
that tag. Run: python -m sim.experiment <group> [<group> ...]      groups: main, ablation, ceiling, curves
"""
import datetime, gzip, json, os, subprocess, sys
from multiprocessing import Pool
from src.common.config import Params
from sim.world import run_world

SEEDS, SOLO = range(30), 500
FROZEN, RESULTS, TAG = "experiments/configs/frozen.json", "experiments/results/sim", "params-frozen"
GUARDED = ["src/common", "src/scorer", "src/gateway", "src/lawyer/lawyer.py", "src/decoy/decoy.py", "app/shop.py", "app/rules.py", "traffic", "sim/world.py", "sim/stack.py", "sim/experiment.py", "sim/analyse.py", FROZEN]


def guard():
    if subprocess.run(["git", "rev-parse", "-q", "--verify", f"{TAG}^{{commit}}"], capture_output=True).returncode:
        sys.exit(f"Refused: tag {TAG} does not exist. Freeze the parameters first.")
    d = subprocess.run(["git", "diff", "--stat", TAG, "--", *GUARDED], capture_output=True, text=True).stdout
    if d:
        sys.exit("Refused: these differ from the frozen version:\n" + d)


def plans():
    f = json.load(open(FROZEN))
    arm = {k: v["settings"] for k, v in f["arms"].items()}
    e6 = arm["E6"]
    p = {"main": {}, "ablation": {}, "ceiling": {}, "curves": {}}
    for a in ("E0", "E1", "E2", "E3", "E4", "E5", "E6"):
        p["main"][a] = {"divert_threshold": 99.0} if a == "E0" else {"arm": a, **arm[a]}
    p["main"]["E6-strict"] = {"arm": "E6", **arm["E6-strict"]}
    for g in ("behaviour", "bait", "identity"):
        p["ablation"][f"E6-no-{g}"] = {"arm": "E6", **e6, "ablate": [g]}
    p["ablation"]["E6-no-stepup"] = {"arm": "E6", **e6, "stepup": False}
    for c in (5.0, 30.0):
        p["ceiling"][f"E6-ceiling-{c:.0f}"] = {"arm": "E6", **e6, "ceiling": c}
    for a in (.005, .02, .05, .1, .2):
        p["curves"][f"E6-alpha-{a}"] = {"arm": "E6", **e6, "alpha": a}
    for t in (5, 15, 60, 300):
        p["curves"][f"E3-timeout-{t}"] = {"arm": "E3", "timeout": t}
    for h in (.02, .05, .1, .2):
        p["curves"][f"E4-threshold-{h}"] = {"arm": "E4", **arm["E4"], "second_threshold": h}
    return Params(**f["params"]), p


def job(a):
    base, upd, mode, seed = a
    if mode == "crowd":
        rows = run_world(base, seed, "test", params_update=upd)[0]
    else:
        rows = run_world(base, f"solo-{seed}", "test", n_users=0, attackers={mode: 1}, params_update=upd)[0]
    return [{"mode": mode, **x} for x in rows]


def main(groups):
    guard()
    base, p = plans()
    os.makedirs(RESULTS, exist_ok=True)
    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    with open("experiments/results/test-opened.log", "a") as f:
        f.write(f"{datetime.datetime.now(datetime.UTC):%Y-%m-%d %H:%M:%S} UTC groups={','.join(groups)} commit={head}\n")
    with Pool() as pool:
        for g in groups:
            for name, upd in p[g].items():
                jobs = [(base, upd, "crowd", s) for s in SEEDS] + [(base, upd, k, i) for k in ("T4", "T8", "T4r") for i in range(SOLO)]
                with gzip.GzipFile(f"{RESULTS}/{name}.jsonl.gz", "wb", mtime=0) as f:
                    for rows in pool.imap(job, jobs, 10):
                        for x in rows:
                            f.write((json.dumps(x) + "\n").encode())
                print(name, "done", flush=True)


if __name__ == "__main__":
    main(sys.argv[1:] or ["main", "ablation", "ceiling", "curves"])
