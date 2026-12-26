# MTD Self-Healing Firewall — PoC

**Moving Target Defense + Self-Healing Architecture**
Research paper demonstration build.

---

## Structure

```
mtd-poc/
├── phase1-setup/
│   └── setup.sh              # Install minikube, Cilium, Falco
│
├── phase2-sandbox/
│   ├── sandbox-pod.yaml      # Deny-all honeypot pod
│   ├── sandbox-networkpolicy.yaml  # Cilium: zero traffic allowed
│   ├── falco-rules.yaml      # LOCK fires on first byte
│   └── deploy.sh             # Deploy + verify tripwire
│
├── phase3-clone/
│   ├── scorer.py             # 8-parameter weighted suspicion scorer
│   ├── clone.py              # Shadow clone: scores + routes sessions
│   ├── clone-deployment.yaml
│   └── Dockerfile
│
├── phase4-lawyer/
│   ├── lawyer.py             # Bail evaluator, 15s ceiling, async
│   └── lawyer-deployment.yaml
│
├── phase5-funnel/
│   ├── funnel.py             # TCP proxy, active-passive pair
│   └── funnel-deployment.yaml
│
├── phase6-spinner/
│   ├── spinner.py            # SPIN/REST, config library, ACK channel
│   ├── commander.py          # Mid-tier authority, wave model, token
│   └── [deployment YAMLs]
│
└── phase7-demo/
    └── demo.py               # End-to-end scripted demo, paper Figure 2
```

---

## Build order

```bash
# Phase 1 — Environment
cd phase1-setup && bash setup.sh

# Phase 2 — Sandbox tripwire
cd ../phase2-sandbox && bash deploy.sh

# Phase 3 — Clone + diversion
cd ../phase3-clone
eval $(minikube docker-env)
docker build -t mtd/clone:latest .
kubectl apply -f clone-deployment.yaml

# Phase 4 — Lawyer
cd ../phase4-lawyer
docker build -t mtd/lawyer:latest .
kubectl apply -f lawyer-deployment.yaml

# Phase 5 — Funnel
cd ../phase5-funnel
docker build -t mtd/funnel:latest .
kubectl apply -f funnel-deployment.yaml

# Phase 6 — Spinner + Commander
cd ../phase6-spinner
docker build -t mtd/spinner:latest -f Dockerfile.spinner .
docker build -t mtd/commander:latest -f Dockerfile.commander .
kubectl apply -f spinner-deployment.yaml
kubectl apply -f commander-deployment.yaml

# Phase 7 — End-to-end demo
cd ../phase7-demo
kubectl port-forward svc/mtd-clone 8080:8080 -n mtd-system &
kubectl port-forward svc/mtd-lawyer 6060:6060 -n mtd-system &
kubectl port-forward svc/mtd-commander 4040:4040 -n mtd-system &
python demo.py
```

---

## What each phase proves

| Phase | Claim validated |
|-------|----------------|
| 2 | Sandbox tripwire fires on first byte — zero simulation |
| 3 | Clone silently diverts hostile sessions; legitimate sessions unaffected |
| 4 | Lawyer pre-computes bail verdict before LOCK fires |
| 5 | Legitimate sessions survive firewall rotation — wire never cuts |
| 6 | Wave rotates automatically: breach → tarpit, warm → active |
| 7 | Full pipeline: attacker in abandoned shell, city has moved |

---

## Key design decisions in the code

**scorer.py** — weights are tunable. Port scanning and known bad IP are high-weight
because they have no innocent explanation. Device fingerprint and access time are
low-weight because VPN users and shift workers trigger them legitimately.

**lawyer.py** — the 15-second ceiling is enforced with `asyncio.wait_for`, not a flag
check. If evaluation logic somehow blocks, the ceiling still fires. Expired defaults
to hostile posture.

**funnel.py** — session state lives in the funnel, not the firewall. The firewall
is stateless by design. Rotation is transparent because the wire terminates at
the funnel, not the firewall.

**commander.py** — pre-emptive SPIN is issued on diversion, not on breach confirmation.
By the time the breach is confirmed, the warm instance is already deployed and waiting.

**demo.py** — each step is independently readable as a paper trace. The `ts()` timestamp
shows elapsed time from demo start, suitable for inclusion as a figure.
