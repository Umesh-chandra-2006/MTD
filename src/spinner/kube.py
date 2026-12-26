"""Starts and stops app instances on Kubernetes through its API. Used only in the GitHub Actions cluster."""
import os, ssl
from aiohttp import ClientError, ClientSession, TCPConnector

SA = "/var/run/secrets/kubernetes.io/serviceaccount"


class KubeDriver:
    def __init__(self, namespace="mtd", image="mtd:ci"):
        self.ns, self.image = namespace, image
        self.base = f"https://{os.environ['KUBERNETES_SERVICE_HOST']}:{os.environ['KUBERNETES_SERVICE_PORT']}"

    async def _api(self, method, path, body=None):
        ctx = ssl.create_default_context(cafile=f"{SA}/ca.crt")
        tok = open(f"{SA}/token").read()
        async with ClientSession(connector=TCPConnector(ssl=ctx), headers={"Authorization": f"Bearer {tok}"}) as c:
            async with c.request(method, self.base + path, json=body) as r:
                if r.status >= 300 and not (method == "DELETE" and r.status == 404):
                    raise RuntimeError(f"{method} {path}: {r.status} {(await r.text())[:300]}")

    async def start(self, name, config, port):
        labels = {"app": "app-front", "instance": name, "config": config}
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "labels": labels},
               "spec": {"automountServiceAccountToken": False, "terminationGracePeriodSeconds": 5,
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                        "containers": [{"name": "app", "image": self.image, "imagePullPolicy": "Never", "command": ["python", "-m", "app.front"],
                                        "env": [{"name": "PORT", "value": str(port)}, {"name": "STORE_URL", "value": "http://store:8001"},
                                                {"name": "MTD_KEY", "valueFrom": {"secretKeyRef": {"name": "mtd", "key": "prod"}}}],
                                        "ports": [{"containerPort": port}],
                                        "readinessProbe": {"httpGet": {"path": "/_health", "port": port}, "periodSeconds": 1},
                                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}}]}}
        svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "labels": labels},
               "spec": {"selector": {"instance": name}, "ports": [{"port": port, "targetPort": port}]}}
        await self._api("POST", f"/api/v1/namespaces/{self.ns}/services", svc)
        await self._api("POST", f"/api/v1/namespaces/{self.ns}/pods", pod)
        return f"http://{name}.{self.ns}.svc.cluster.local:{port}"

    async def healthy(self, url):
        try:
            async with ClientSession() as c, c.get(url + "/_health", timeout=1) as r:
                return r.status == 200
        except (ClientError, TimeoutError, OSError):
            return False

    async def stop(self, name):
        await self._api("DELETE", f"/api/v1/namespaces/{self.ns}/pods/{name}")
        await self._api("DELETE", f"/api/v1/namespaces/{self.ns}/services/{name}")
