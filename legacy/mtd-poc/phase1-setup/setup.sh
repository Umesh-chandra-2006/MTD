#!/bin/bash
# ============================================================
# MTD Self-Healing Firewall — Phase 1: Environment Setup
# ============================================================
# Installs: minikube, kubectl, Helm, Cilium, Falco
# Run as a non-root user with sudo privileges.
# ============================================================

set -e

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

log()   { echo -e "${GREEN}[MTD]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERR]${NC} $1"; exit 1; }

# ─── 1. minikube ───────────────────────────────────────────
log "Installing minikube..."
curl -LO https://storage.googleapis.com/minikube/releases/latest/minikube-linux-amd64
sudo install minikube-linux-amd64 /usr/local/bin/minikube
rm minikube-linux-amd64

# ─── 2. kubectl ────────────────────────────────────────────
log "Installing kubectl..."
KUBECTL_VER=$(curl -s https://dl.k8s.io/release/stable.txt)
curl -LO "https://dl.k8s.io/release/${KUBECTL_VER}/bin/linux/amd64/kubectl"
sudo install kubectl /usr/local/bin/kubectl
rm kubectl

# ─── 3. Helm ───────────────────────────────────────────────
log "Installing Helm..."
curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

# ─── 4. Start minikube with no default CNI (Cilium will handle it) ──
log "Starting minikube cluster (no default CNI)..."
minikube start \
  --network-plugin=cni \
  --cni=false \
  --driver=docker \
  --cpus=4 \
  --memory=8192 \
  --kubernetes-version=v1.28.0

# ─── 5. Cilium ─────────────────────────────────────────────
log "Installing Cilium CNI..."
helm repo add cilium https://helm.cilium.io/
helm repo update
helm install cilium cilium/cilium \
  --namespace kube-system \
  --set kubeProxyReplacement=partial \
  --set hostServices.enabled=false \
  --set externalIPs.enabled=true \
  --set nodePort.enabled=true \
  --set hostPort.enabled=true \
  --set image.pullPolicy=IfNotPresent \
  --set ipam.mode=kubernetes

log "Waiting for Cilium to be ready..."
kubectl -n kube-system rollout status ds/cilium --timeout=120s

# ─── 6. Falco ──────────────────────────────────────────────
log "Installing Falco..."
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update
helm install falco falcosecurity/falco \
  --namespace falco \
  --create-namespace \
  --set tty=true \
  --set falco.grpc.enabled=true \
  --set falco.grpcOutput.enabled=true

log "Waiting for Falco to be ready..."
kubectl -n falco rollout status ds/falco --timeout=120s

# ─── 7. MTD namespace ──────────────────────────────────────
log "Creating mtd-system namespace..."
kubectl create namespace mtd-system || true

# ─── 8. Verify ─────────────────────────────────────────────
log "Verifying installation..."
echo ""
echo "=== kubectl version ==="
kubectl version --short

echo ""
echo "=== Cilium pods ==="
kubectl -n kube-system get pods -l k8s-app=cilium

echo ""
echo "=== Falco pods ==="
kubectl -n falco get pods

echo ""
log "Phase 1 complete. Cluster is ready."
log "Next: cd ../phase2-sandbox && ./deploy.sh"
