"""Builds every number, table and figure of the paper from experiments/results. Run: python -m paper.make

Numbers reach the text only through \\R{key}. The script stops if the text uses a key that no results file provides."""
import json, re, sys

R = "experiments/results/"
load = lambda f: json.load(open(R + f))
pct = lambda x, n=1: f"{100 * x:.{n}f}"
num = {}


def interval(m, k=100, n=1):
    lo, hi = m["ci95"]
    return f"{k * lo:.{n}f} to {k * hi:.{n}f}"


def simulation(s):
    a, h = s["arms"], s["hypotheses"]
    for n, d in a.items():
        for m in ("wrongful_diversion", "recovery", "interruption"):
            if m in d:
                num[f"{n}.{m}"], num[f"{n}.{m}.ci"] = pct(d[m]["value"]), interval(d[m])
        if "stuck_seconds" in d:
            num[f"{n}.stuck"], num[f"{n}.stuck.ci"] = f"{d['stuck_seconds']['value']:.0f}", interval(d["stuck_seconds"], 1, 0)
        num[f"{n}.diverted"], num[f"{n}.innocents"] = d["innocents_diverted"], d["innocents"]
        num[f"{n}.ttr50"], num[f"{n}.ttr95"] = d["time_to_release_median"], d["time_to_release_p95"]
        for k, w in d["wrongful_release"].items():
            if w["diverted"]:
                num[f"{n}.{k}"], num[f"{n}.{k}.upper"], num[f"{n}.{k}.campaign"] = pct(w["rate"]), pct(w["upper95"]), pct(w["campaign_rate"])
                num[f"{n}.{k}.n"], num[f"{n}.{k}.released"], num[f"{n}.{k}.escaped"] = w["diverted"], w["first_session_released"], w["escaped"]
            num[f"{n}.{k}.goal"], num[f"{n}.{k}.goalafter"] = w["reached_goal"], w["goal_after_release"]
        for k, w in d["attackers_in_crowd"].items():
            num[f"{n}.crowd.{k}.goal"], num[f"{n}.crowd.{k}.n"], num[f"{n}.crowd.{k}.diverted"] = w["reached_goal"], w["n"], w["diverted"]
        for k, w in d["by_innocent_kind"].items():
            num[f"{n}.kind.{k}.diverted"], num[f"{n}.kind.{k}.n"], num[f"{n}.kind.{k}.recovered"] = w["diverted"], w["n"], w["recovered"]
    num["H1.reduction"], num["H1.reduction.E5"] = pct(h["H1"]["E2"]["reduction"]), pct(h["H1"]["E5"]["reduction"])
    for r in ("E3", "E4", "E5"):
        x = h["H3"][r]
        num[f"H3.{r}.diff"], num[f"H3.{r}.ci"], num[f"H3.{r}.p"] = f"{100 * x['recovery']['difference']:+.1f}", interval(x["recovery"]), f"{x['p_holm']:.3f}"
    num["H3.E5.hi"] = pct(h["H3"]["E5"]["recovery"]["ci95"][1])
    # After the fact: the same recovery counts without the price scripts, which are nearly half of all diverted innocents.
    for n in ("E5", "E6"):
        kinds = a[n]["by_innocent_kind"]
        d, ok = (sum(w[f] for k, w in kinds.items() if k != "price_script") for f in ("diverted", "recovered"))
        num[f"{n}.people.diverted"], num[f"{n}.people.recovered"], num[f"{n}.people.rate"] = d, ok, pct(ok / d)
    num["scripts.share"] = pct(a["E6"]["by_innocent_kind"]["price_script"]["diverted"] / a["E6"]["innocents_diverted"], 0)
    b, k = json.load(open("experiments/configs/frozen.json"))["params"]["likelihood"]["behaviour"]["task_many"]
    num["lik.task_many"] = f"{k / b:.1f}"
    verdict = lambda b: "supported" if b else "not supported"
    for k in ("H1", "H2", "H3"):
        num[k] = verdict(h[k]["supported"])


def others(search, frame, flood, rec, post, clu):
    for n, d in search.items():
        f = d["on_fresh"]
        num[f"search.{n}.released"], num[f"search.{n}.n"], num[f"search.{n}.rate"], num[f"search.{n}.upper"] = f["first_released"], f["diverted"], pct(f["first_rate"]), pct(f["first_upper95"])
        num[f"search.{n}.goal"], num["search.plans"] = f["goal_any"], d["plans_tried"]
    for k, d in frame.items():
        num[f"{k}.diverted"], num[f"{k}.locked"], num[f"{k}.attempts"] = d["diverted"], d["locked"], d["framing_attempts"]
    for k, d in flood.items():
        k = k.replace(" flooders=", ".flood")
        num[f"{k}.recovery"], num[f"{k}.recovered"], num[f"{k}.diverted"], num[f"{k}.full"] = pct(d["recovery"]), d["recovered"], d["diverted"], d["queue_full_offers"]
    num["back.own"], num["back.thief"] = rec["own account"]["most_for_one_attacker"], rec["thief without the code"]["let_back_in_total"]
    num["back.tries"], num["back.n"] = rec["own account"]["tries_each"], rec["own account"]["attackers"]
    for x in post["rows"]:
        k = f"post.{x['arm']}.{'patient' if x['patient_T2'] else 'short'}.{x['denied_ttl']:.0f}"
        num[f"{k}.goal"], num[f"{k}.n"], num[f"{k}.stuck"] = x["T2_reached_goal"], x["T2"], f"{x['innocent_mean_stuck']:.0f}"
    r, f, i = clu["rotation"], clu["failover"], clu["innocents"]
    for k in ("rotations", "peak_wave", "sessions", "broken_sessions", "requests", "failed_requests"):
        num[f"rot.{k}"] = r[k]
    num["rot.upper"], num["cluster.repeats"] = pct(r["broken_upper95"], 2), clu["repeats"]
    num["cluster.checks"], num["cluster.failed"] = clu["checks_per_run"], len(clu["checks_failed"])
    num["H4.rate"] = "met" if clu["H4"]["supported_by_rate"] else "not met"
    num["H4.bound"] = "met" if clu["H4"]["supported_by_bound"] else "not met"
    num["fail.lo"], num["fail.hi"], num["fail.requests"], num["fail.failed"] = min(f["seconds"]), max(f["seconds"]), f["requests"], f["failed_requests"]
    num["fail.sessions"], num["fail.hit"] = f["sessions"], f["sessions_with_a_failed_request"]
    num["fail.share"] = pct(f["failed_requests"] / f["requests"])
    b = [x for x in clu["breach_to_move_seconds"] if x is not None]
    num["breach.lo"], num["breach.hi"], num["falco.false"] = min(b), max(b), clu["falco_false_alarms"]
    num["cl.n"], num["cl.released"], num["cl.median"], num["cl.p95"] = i["n"], i["released"], i["median_seconds"], i["p95_seconds"]
    for q, k in (("p50_ms", "p50"), ("p95_ms", "p95")):
        for a in ("E0", "E6"):
            num[f"lat.{a}.{k}"] = clu["latency"][a][q]["median"]
        v = clu["added_latency_ms"][q]
        num[f"lat.add.{k}"], num[f"lat.add.{k}.lo"], num[f"lat.add.{k}.hi"] = v["median"], min(v["runs"]), max(v["runs"])


def row(*c):
    return " & ".join(str(x) for x in c) + r" \\" + "\n"


def tables(s):
    out = ""
    for a, label in (("E2", "E2 no release"), ("E3", "E3 timeout"), ("E4", "E4 second threshold"), ("E5", "E5 step-up only"), ("E6", "E6 lawyer")):
        d = s["arms"][a]
        w = d["wrongful_release"]
        out += row(label, num[f"{a}.recovery"], num[f"{a}.interruption"], num[f"{a}.stuck"], *(f"{num[f'{a}.{k}']} ({num[f'{a}.{k}.upper']})" for k in ("T4", "T8", "T4r")))
    open("paper/tab_main.tex", "w").write(out)
    out = ""
    for a, label in (("E6", "Full lawyer"), ("E6-no-behaviour", "No behaviour"), ("E6-no-bait", "No bait"), ("E6-no-identity", "No identity"), ("E6-no-stepup", "No step-up"), ("E6-ceiling-5", "Ceiling 5 s"), ("E6-ceiling-30", "Ceiling 30 s")):
        out += row(label, num[f"{a}.recovery"], num[f"{a}.stuck"], num[f"{a}.T4"], num[f"{a}.T8"], num[f"{a}.T4r"])
    open("paper/tab_ablation.tex", "w").write(out)
    out = ""
    for k, label in (("T1", "T1 scanner"), ("T2", "T2 exploiter"), ("T3", "T3 password guesser"), ("T4", "T4 bail seeker"), ("T4r", "T4r registered"), ("T8", "T8 account thief")):
        out += row(label, *(num[f"{a}.crowd.{k}.goal"] for a in ("E0", "E1", "E2", "E3", "E4", "E5", "E6")))
    open("paper/tab_goals.tex", "w").write(out)


def figure(s):
    """Recovery against the worse of the T4 and T8 wrongful release rates, one point per setting."""
    def pts(names):
        out = ""
        for n in names:
            d = s["arms"][n]
            x = max(d["wrongful_release"][k]["rate"] for k in ("T4", "T8"))
            out += f"({100 * x:.1f},{100 * d['recovery']['value']:.1f}) "
        return out
    open("paper/fig_points.tex", "w").write(
        r"\addplot[only marks,mark=square*,mark size=2.6pt,color=cThree] coordinates {" + pts(f"E3-timeout-{t}" for t in (5, 15, 60, 300)) + "};\n"
        r"\addplot[only marks,mark=triangle*,mark size=3.2pt,color=cFour] coordinates {" + pts(f"E4-threshold-{t}" for t in ("0.02", "0.05", "0.1", "0.2")) + "};\n"
        r"\addplot[only marks,mark=*,mark size=2.6pt,color=cSix] coordinates {" + pts(f"E6-alpha-{t}" for t in ("0.005", "0.02", "0.05", "0.1", "0.2")) + "};\n"
        r"\addplot[only marks,mark=x,mark size=3.6pt,very thick,color=black] coordinates {" + pts(["E5"]) + "};\n")


def main():
    s = load("summary.json")
    simulation(s)
    others(load("g8/search.json"), load("g8/frame.json"), load("g8/flood.json"), load("g8/recovery.json"), load("posthoc-denial.json"), load("cluster-summary.json"))
    tables(s)
    figure(s)
    used = set(re.findall(r"\\R\{([^}]*)\}", open("paper/paper.tex").read()))
    missing = sorted(k for k in used if num.get(k) is None)
    if missing:
        sys.exit(f"The paper uses numbers that no results file provides: {missing}")
    with open("paper/numbers.tex", "w") as f:
        f.write("% Generated by paper/make.py. Do not edit.\n" + "".join(f"\\expandafter\\def\\csname r@{k}\\endcsname{{{num[k]}}}\n" for k in sorted(used)))
    print(len(used), "numbers traced")


if __name__ == "__main__":
    main()
