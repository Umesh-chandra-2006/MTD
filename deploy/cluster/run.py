"""Drives the cluster test from the CI runner and writes one JSON file. Uses only kubectl and the standard library.

A check that fails is recorded and makes the job fail at the end. Measurements are recorded whatever they show.
"""
import json, subprocess, sys, time

OUT, checks = {"started": time.time()}, {}


def sh(*a, inp=None, ok=True, timeout=300):
    r = subprocess.run(a, input=inp, capture_output=True, text=True, timeout=timeout)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(a)}\n{r.stdout[-1500:]}\n{r.stderr[-1500:]}")
    return r.stdout


def check(name, good, detail=None):
    checks[name] = {"pass": bool(good), "detail": detail}
    print(("PASS " if good else "FAIL ") + name, json.dumps(detail)[:600], flush=True)


def deploy(arm):
    sh("kubectl", "apply", "-f", "-", inp=sh(sys.executable, "-m", "deploy.render", arm))
    for d in ("store", "decoy", "lawyer", "central", "commander", "operator-funnel", "tripwire"):
        sh("kubectl", "-n", "mtd", "rollout", "status", f"deploy/{d}", "--timeout=180s", timeout=200)
    until(lambda: len(active()) == 1, 60)


def active():
    d = json.loads(sh("kubectl", "-n", "mtd", "get", "pods", "-l", "tier=funnel", "-o", "json"))
    return [p["metadata"]["labels"]["app"] for p in d["items"] if not p["metadata"].get("deletionTimestamp") and any(c.get("ready") for c in p["status"].get("containerStatuses", []))]


def until(f, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if f():
            return True
        time.sleep(.5)
    return False


def pod(name):
    """A client pod in its own namespace: its own address, like a separate machine."""
    spec = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "outside"},
            "spec": {"automountServiceAccountToken": False, "containers": [{"name": "c", "image": "mtd:ci", "imagePullPolicy": "Never", "command": ["sleep", "infinity"]}]}}
    sh("kubectl", "apply", "-f", "-", inp=json.dumps(spec))
    sh("kubectl", "-n", "outside", "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=90s")


def client(name, *a, timeout=300):
    return json.loads(sh("kubectl", "-n", "outside", "exec", name, "--", "python", "-m", "deploy.cluster.client", *map(str, a), timeout=timeout).strip().splitlines()[-1])


def client_bg(name, *a):
    return subprocess.Popen(["kubectl", "-n", "outside", "exec", name, "--", "python", "-m", "deploy.cluster.client", *map(str, a)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def result(p):
    o, e = p.communicate(timeout=300)
    if p.returncode:
        raise RuntimeError(e[-1500:])
    return json.loads(o.strip().splitlines()[-1])


def ctl(what):
    return json.loads(sh("kubectl", "-n", "mtd", "exec", "deploy/commander", "--", "python", "-m", "deploy.cluster.ctl", what))


def main():
    sh("kubectl", "create", "ns", "outside")
    for n in ("people", "attacker", "load"):
        pod(n)

    deploy("E6")
    check("one funnel is active", len(active()) == 1, active())
    check("commander has an app instance and a spare", until(lambda: len(ctl("state")["wave"]) == 2, 60), ctl("state")["wave"])
    r = client("attacker", "reach")
    check("only the public door and the tripwire can be reached", {k for k, v in r.items() if v} == {"shop:80", "tripwire:2222"}, r)

    # G6: one scripted attack, and innocent recovery, with real components.
    pod("attacker2")                                     # a fresh address, because the last one touched the tripwire
    a = client("attacker2", "attacker")
    check("attack never gets the production secret", not a["secret"], a)
    OUT["innocents"] = client("people", "innocents", 1, 20)
    rel = [x for x in OUT["innocents"] if x["released"]]
    check("diverted innocent users return to production", rel and all(x["diverted"] for x in OUT["innocents"]), {"diverted": sum(x["diverted"] for x in OUT["innocents"]), "released": len(rel)})
    check("a change made in the decoy survives release", any(x.get("write_kept") for x in rel))

    # Rotation under load (H4).
    p = client_bg("load", "load", 40, 90)
    time.sleep(3)
    n, peak = 0, 0
    while p.poll() is None and n < 8:
        n += ctl("rotate")["ok"]
        peak = max(peak, len(ctl("state")["wave"]))
        time.sleep(3)
    OUT["rotation"] = {"rotations": n, "peak_wave": peak, **result(p)}
    check("rotation happened and stayed within the cap", n >= 3 and peak <= 3, {k: v for k, v in OUT["rotation"].items() if k != "latencies_ms"})

    # Falco must stay silent while nothing is wrong. Everything so far, 8 rotations included, was normal for the pods.
    def alarms():
        out = []
        for line in sh("kubectl", "-n", "falco", "logs", "-l", "app.kubernetes.io/name=falco", "-c", "falco", "--tail=-1").splitlines():
            if line.startswith("{") and "Unexpected program" in line:
                f = json.loads(line)["output_fields"]
                out.append({k: f.get(k) for k in ("k8s.pod.name", "proc.cmdline")})
        return out
    before = alarms()
    OUT["falco_false_alarms"] = {"count": len(before), "examples": before[:10]}
    check("Falco raises no alarm on normal pods", not before, OUT["falco_false_alarms"])

    # Breach: an unexpected program in the active app pod must make Falco fire and the app move.
    bad = ctl("state")["active"]
    t = time.time()
    sh("kubectl", "-n", "mtd", "exec", bad, "--", "/bin/ls", "/", ok=False)
    moved = until(lambda: ctl("state")["active"] != bad, 60)
    st = ctl("state")
    took = round(time.time() - t, 1)
    time.sleep(5)
    new = alarms()[len(before):]
    named = {a["k8s.pod.name"] for a in new}
    check("a strange program in a pod makes the app move, and only that pod is accused", moved and named == {bad}, {"seconds": took, "alarms": new[:6]})
    OUT["breach_to_move_seconds"] = took
    check("the breached pod is gone", until(lambda: bad not in sh("kubectl", "-n", "mtd", "get", "pods", "-o", "name"), 60))

    # An intruder that copies the name of a start helper must still be noticed.
    bad = ctl("state")["active"]
    n = len(alarms())
    fake = "import subprocess,os; subprocess.run(['mount-product-f', '/'], executable='/bin/ls')"
    sh("kubectl", "-n", "mtd", "exec", bad, "--", "python", "-c", fake, ok=False)
    time.sleep(6)
    check("copying a helper's name does not hide an intruder", bad in {a["k8s.pod.name"] for a in alarms()[n:]}, alarms()[n:][:4])

    # Failover under load.
    old = active()[0]
    p = client_bg("load", "load", 20, 40)
    time.sleep(5)
    t = time.time()
    sh("kubectl", "-n", "mtd", "delete", "pod", "-l", f"app={old}", "--grace-period=0", "--force")
    ok = until(lambda: active() and active() != [old], 45)
    OUT["failover"] = {"seconds": round(time.time() - t, 1), **result(p)}
    check("the passive funnel takes over", ok and ctl("state")["funnel"] != old, {k: v for k, v in OUT["failover"].items() if k != "latencies_ms"})

    # Latency, with and without the defence. Same clients, same machine, one after the other.
    # The order alternates between repeats, so that a warm-up effect cannot favour one side.
    for arm in (("E6", "E0") if int(sys.argv[2]) % 2 else ("E0", "E6")):
        deploy(arm)
        time.sleep(3)
        client("load", "load", 20, 10)
        OUT[f"latency_{arm}"] = client("load", "load", 20, 60)
        print(arm, {k: v for k, v in OUT[f"latency_{arm}"].items() if k != "latencies_ms"}, flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        check("the run finished", False, str(e)[-1500:])
    OUT["checks"] = checks
    json.dump(OUT, open(sys.argv[1], "w"), indent=1)
    sys.exit(0 if all(c["pass"] for c in checks.values()) else 1)
