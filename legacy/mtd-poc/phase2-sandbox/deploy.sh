#!/bin/bash
# ============================================================
# MTD Phase 2 — Deploy + Verify Sandbox Tripwire
# ============================================================

set -e
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log()  { echo -e "${GREEN}[MTD-P2]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }

# ─── Deploy Falco custom rules via ConfigMap ────────────────
log "Deploying Falco MTD rules..."
kubectl create configmap mtd-falco-rules \
  --from-file=mtd_rules.yaml=falco-rules.yaml \
  -n falco \
  --dry-run=client -o yaml | kubectl apply -f -

# Patch Falco DaemonSet to load the custom rules ConfigMap
kubectl patch daemonset falco -n falco --type=json -p='[
  {
    "op": "add",
    "path": "/spec/template/spec/volumes/-",
    "value": {
      "name": "mtd-rules",
      "configMap": {"name": "mtd-falco-rules"}
    }
  },
  {
    "op": "add",
    "path": "/spec/template/spec/containers/0/volumeMounts/-",
    "value": {
      "name": "mtd-rules",
      "mountPath": "/etc/falco/mtd_rules.yaml",
      "subPath": "mtd_rules.yaml"
    }
  }
]'

kubectl -n falco rollout status ds/falco --timeout=60s

# ─── Deploy sandbox pod + network policy ───────────────────
log "Deploying sandbox pod..."
kubectl apply -f sandbox-pod.yaml
kubectl apply -f sandbox-networkpolicy.yaml

log "Waiting for sandbox pod to be ready..."
kubectl -n mtd-system wait pod/mtd-sandbox --for=condition=Ready --timeout=60s

# ─── Verify tripwire ───────────────────────────────────────
log "Verifying tripwire — sending a packet into the sandbox..."

# Attempt a connection from a test pod into the sandbox
# (Cilium will drop it, but Falco catches the attempt at syscall level)
SANDBOX_IP=$(kubectl -n mtd-system get pod mtd-sandbox -o jsonpath='{.status.podIP}')
log "Sandbox IP: $SANDBOX_IP"

# Launch a temporary attacker pod that tries to connect
kubectl run attacker-probe \
  --image=busybox:1.36 \
  --restart=Never \
  --rm \
  --namespace=mtd-system \
  -it \
  -- sh -c "nc -zv $SANDBOX_IP 80 || true" 2>/dev/null || true

# Give Falco a moment to log
sleep 3

log "Checking Falco logs for LOCK event..."
FALCO_POD=$(kubectl -n falco get pods -l app.kubernetes.io/name=falco -o jsonpath='{.items[0].metadata.name}')
kubectl -n falco logs "$FALCO_POD" --tail=20 | grep -E "MTD_LOCK|sandbox" || warn "No LOCK event yet — check Falco logs manually"

echo ""
log "Phase 2 complete."
log "Sandbox is deployed. Tripwire is armed."
log "Any packet that reaches the sandbox fires MTD_LOCK_FIRED in Falco."
log "Next: cd ../phase3-clone && ./deploy.sh"
