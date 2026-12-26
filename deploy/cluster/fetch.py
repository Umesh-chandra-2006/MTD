"""Copies the raw result files of one cluster run out of its job logs and checks them against the logged checksum.
Run: python -m deploy.cluster.fetch <run id>"""
import base64, gzip, hashlib, json, os, re, subprocess, sys

REPO, OUT = "repos/Umesh-chandra-2006/MTD/actions", "experiments/results/cluster"
api = lambda p: subprocess.run(["gh", "api", f"{REPO}/{p}"], capture_output=True, text=True, check=True).stdout


def main(run):
    os.makedirs(OUT, exist_ok=True)
    info = json.loads(api(f"runs/{run}"))
    for j in json.loads(api(f"runs/{run}/jobs"))["jobs"]:
        lines = [re.sub(r"^\S+Z ", "", x) for x in api(f"jobs/{j['id']}/logs").splitlines()]
        want, name = next(m.groups() for m in (re.match(r"([0-9a-f]{64})  (results-\d+\.json)$", x) for x in lines) if m)
        raw = gzip.decompress(base64.b64decode("".join(lines[lines.index("RESULT-BEGIN") + 1:lines.index("RESULT-END")])))
        if hashlib.sha256(raw).hexdigest() != want:
            sys.exit(f"{name}: checksum does not match")
        json.loads(raw)
        open(f"{OUT}/{name}", "wb").write(raw)
        print(name, len(raw), "bytes, checksum ok,", j["conclusion"])
    json.dump({"run": run, "commit": info["head_sha"], "conclusion": info["conclusion"], "started": info["run_started_at"]}, open(f"{OUT}/source.json", "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1])
