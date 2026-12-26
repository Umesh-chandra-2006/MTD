"""Writes the Kubernetes manifests to standard output. One place describes every component, so settings cannot drift.

Usage: python -m deploy.render [arm]      then pipe into kubectl apply -f -
"""
import json, sys

NS, IMAGE = "mtd", "mtd:ci"
SAFE = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}


def secret(key):
    return {"valueFrom": {"secretKeyRef": {"name": "mtd", "key": key}}}


def component(name, module, ports, env=(), key=None, probe=None, sa=None, labels=None):
    env = ([{"name": "MTD_KEY", **secret(key)}] if key else []) + [{"name": "PORT", "value": str(ports[0])}] + [{"name": k, "value": v} if isinstance(v, str) else {"name": k, **v} for k, v in dict(env).items()]
    c = {"name": name, "image": IMAGE, "imagePullPolicy": "Never", "command": ["python", "-m", module], "env": env, "ports": [{"containerPort": p} for p in ports],
         "securityContext": SAFE, "volumeMounts": [{"name": "log", "mountPath": "/log"}]}
    if probe:
        c["readinessProbe"] = {"httpGet": {"path": probe[0], "port": probe[1]}, "periodSeconds": 1, "failureThreshold": 1}
    spec = {"containers": [c], "volumes": [{"name": "log", "emptyDir": {}}], "automountServiceAccountToken": bool(sa), "terminationGracePeriodSeconds": 2,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}}}
    if sa:
        spec["serviceAccountName"] = sa
    lab = {"app": name, **(labels or {})}
    meta = lambda: {"name": name, "namespace": NS}
    return [{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta(), "spec": {"replicas": 1, "strategy": {"type": "Recreate"}, "selector": {"matchLabels": {"app": name}},
                                                                                       "template": {"metadata": {"labels": lab}, "spec": spec}}},
            {"apiVersion": "v1", "kind": "Service", "metadata": meta(), "spec": {"publishNotReadyAddresses": True, "selector": {"app": name}, "ports": [{"name": f"p{p}", "port": p} for p in ports]}}]


def policy(name, target, frm, ports):
    """Allows `frm` to reach `target` on `ports`. Everything not listed is denied."""
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": name, "namespace": NS},
            "spec": {"podSelector": {"matchLabels": target}, "policyTypes": ["Ingress"], "ingress": [{"from": frm, **({"ports": [{"port": p} for p in ports]} if ports else {})}]}}


def pods(**labels):
    return {"podSelector": {"matchLabels": labels}}


def egress(name, target, to):
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": f"out-{name}", "namespace": NS},
            "spec": {"podSelector": {"matchLabels": target}, "policyTypes": ["Egress"],
                     "egress": [{"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}], "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]}]
                     + ([{"to": to}] if to else [])}}


def everything(arm="E6", rotate_every="0"):
    fun = {"DECOY_URL": "http://decoy:8002", "LAWYER_URL": "http://lawyer:8003", "MTD_PARAMS": "experiments/configs/frozen.json", "MTD_ARM": arm, "MTD_LEDGER": "/log/events.jsonl", "CONTROL_PORT": "8100",
           **{f"KEY_{n.upper()}": secret(n) for n in ("session", "prod", "decoy", "lawyer", "control", "tripwire")}}
    out = [{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "spinner", "namespace": NS}},
           {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "spinner", "namespace": NS},
            "rules": [{"apiGroups": [""], "resources": ["pods", "services"], "verbs": ["create", "delete"]}]},
           {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "spinner", "namespace": NS},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "spinner"}, "subjects": [{"kind": "ServiceAccount", "name": "spinner", "namespace": NS}]}]
    out += component("store", "app.server", [8001], key="prod", probe=("/_health", 8001))
    out += component("decoy", "src.decoy.server", [8002], key="decoy", probe=("/_health", 8002))
    out += component("lawyer", "src.lawyer.server", [8003], {"MTD_PARAMS": "experiments/configs/frozen.json", "MTD_ARM": arm}, key="lawyer", probe=("/_health", 8003))
    out += component("central", "src.central.server", [8004], key="central", probe=("/_health", 8004))
    for a, b in (("a", "b"), ("b", "a")):
        out += component(f"funnel-{a}", "src.funnel.server", [8000, 8100], {**fun, "PEER_URL": f"http://funnel-{b}:8100"}, probe=("/_health/active", 8100), labels={"tier": "funnel"})
    out += component("commander", "src.commander.server", [8005], {"FUNNELS": "funnel-a=http://funnel-a:8100,funnel-b=http://funnel-b:8100", "CENTRAL_URL": "http://central:8004", "ROTATE_EVERY": rotate_every,
                                                                 "MTD_LEDGER": "/log/events.jsonl", "FALCO_TOKEN": secret("falco"), "KEY_CENTRAL": secret("central")}, key="control", probe=("/_health", 8005), sa="spinner")
    out += component("operator-funnel", "src.operator.server", [8006], {"LAYER": "funnel", "COMMANDER_URL": "http://commander:8005", "WATCH": "funnel-a=http://funnel-a:8100,funnel-b=http://funnel-b:8100"}, key="control")
    out += component("tripwire", "src.decoy.tripwire", [2222], {"FUNNELS": "http://funnel-a:8100,http://funnel-b:8100"}, key="tripwire")
    # The public door leads to whichever funnel is active.
    out.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "shop", "namespace": NS}, "spec": {"selector": {"tier": "funnel"}, "ports": [{"port": 80, "targetPort": 8000}]}})

    outside = [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "outside"}}}]
    out.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "deny-all", "namespace": NS}, "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}})
    f, c, o, front = {"tier": "funnel"}, {"app": "commander"}, {"app": "operator-funnel"}, {"app": "app-front"}
    out += [policy("public", f, outside, [8000]), policy("tripwire", {"app": "tripwire"}, outside, [2222]),
            policy("funnel-control", f, [pods(**f), pods(**c), pods(**o), pods(app="tripwire")], [8100]),
            policy("store", {"app": "store"}, [pods(**front)], [8001]), policy("front", front, [pods(**f), pods(**c)], None),
            policy("decoy", {"app": "decoy"}, [pods(**f)], [8002]), policy("lawyer", {"app": "lawyer"}, [pods(**f)], [8003]),
            policy("central", {"app": "central"}, [pods(**c)], [8004]),
            policy("commander", c, [pods(**o), {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "falco"}}}], [8005]),
            egress("funnel", f, [pods(**f), pods(**front), pods(app="decoy"), pods(app="lawyer")]), egress("front", front, [pods(app="store")]),
            egress("operator", o, [pods(**f), pods(**c)]), egress("tripwire", {"app": "tripwire"}, [pods(**f)]),
            egress("commander", c, [pods(**f), pods(**front), pods(app="central")]),
            # The commander also needs the Kubernetes API, to start and stop app instances.
            {"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": {"name": "commander-api", "namespace": NS},
             "spec": {"endpointSelector": {"matchLabels": c}, "egress": [{"toEntities": ["kube-apiserver"]}]}}]
    return {"apiVersion": "v1", "kind": "List", "items": out}


if __name__ == "__main__":
    json.dump(everything(*sys.argv[1:]), sys.stdout, indent=1)
