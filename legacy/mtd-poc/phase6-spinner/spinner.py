"""
MTD Phase 6 — Spinner
======================
Isolated subsystem. No inbound connections from the public network.
Two-word vocabulary: SPIN and REST.

Holds a pre-seeded library of firewall configurations.
On SPIN: deploys a new firewall instance from the config library.
On REST: does nothing (returns to idle state).
ACK returned via a separate isolated channel after the instance is confirmed live.

Counter-configs (targeting known breach techniques) are added to the
library over time. Expert attacks get demoted to script kiddie status
with each confirmed encounter.
"""

import asyncio
import json
import logging
import os
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from aiohttp import web

logger = logging.getLogger("mtd.spinner")

SPINNER_PORT   = int(os.getenv("SPINNER_PORT", "5050"))
NAMESPACE      = os.getenv("K8S_NAMESPACE", "mtd-system")
ACK_CHANNEL    = os.getenv("ACK_CHANNEL_URL", "http://mtd-commander:4040/ack")
MAX_RETRY      = int(os.getenv("ACK_MAX_RETRY", "3"))
ACK_TIMEOUT    = float(os.getenv("ACK_TIMEOUT_SECONDS", "30.0"))


# ─── Config library ──────────────────────────────────────────────────────────

@dataclass
class FirewallConfig:
    config_id: str
    name: str
    description: str
    k8s_template: dict          # Kubernetes Deployment spec
    counter_techniques: List[str] = field(default_factory=list)
    use_count: int = 0


# Pre-seeded config library
# In production: Central adds counter-configs after confirmed breach analysis
CONFIG_LIBRARY: Dict[str, FirewallConfig] = {
    "default-v1": FirewallConfig(
        config_id="default-v1",
        name="Standard Firewall",
        description="Default stateless firewall configuration",
        k8s_template={
            "image": "mtd/firewall:latest",
            "env": [
                {"name": "FIREWALL_MODE", "value": "standard"},
                {"name": "RATE_LIMIT_RPS", "value": "1000"},
            ],
        },
        counter_techniques=[],
    ),
    "counter-portscan-v1": FirewallConfig(
        config_id="counter-portscan-v1",
        name="Anti-PortScan Firewall",
        description="Tightened config targeting port scanning techniques",
        k8s_template={
            "image": "mtd/firewall:latest",
            "env": [
                {"name": "FIREWALL_MODE", "value": "anti-portscan"},
                {"name": "PORT_SCAN_THRESHOLD", "value": "3"},
                {"name": "RATE_LIMIT_RPS", "value": "500"},
            ],
        },
        counter_techniques=["port_scanning"],
    ),
    "counter-slowloris-v1": FirewallConfig(
        config_id="counter-slowloris-v1",
        name="Anti-Slowloris Firewall",
        description="Targets slow connection exhaustion attacks",
        k8s_template={
            "image": "mtd/firewall:latest",
            "env": [
                {"name": "FIREWALL_MODE", "value": "anti-slowloris"},
                {"name": "CONNECTION_TIMEOUT_MS", "value": "5000"},
                {"name": "MIN_RECV_RATE_BYTES", "value": "100"},
            ],
        },
        counter_techniques=["slowloris", "connection_exhaustion"],
    ),
}


@dataclass
class SpinRecord:
    spin_id: str
    config_id: str
    instance_name: str
    spun_at: float = field(default_factory=time.time)
    ack_received: bool = False
    ack_at: Optional[float] = None
    retry_count: int = 0


active_spins: Dict[str, SpinRecord] = {}


# ─── Kubernetes helpers ───────────────────────────────────────────────────────

def _kubectl(*args) -> subprocess.CompletedProcess:
    """Run kubectl with the given args. Returns CompletedProcess."""
    cmd = ["kubectl"] + list(args)
    logger.debug(f"[SPINNER] kubectl {' '.join(args)}")
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def _build_deployment_manifest(instance_name: str, config: FirewallConfig) -> dict:
    """Build a Kubernetes Deployment manifest from a config template."""
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": instance_name,
            "namespace": NAMESPACE,
            "labels": {
                "app": "mtd-firewall",
                "role": "firewall",
                "config-id": config.config_id,
                "managed-by": "mtd-spinner",
            },
        },
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": instance_name}},
            "template": {
                "metadata": {"labels": {"app": instance_name, "role": "firewall"}},
                "spec": {
                    "containers": [{
                        "name": "firewall",
                        "image": config.k8s_template["image"],
                        "imagePullPolicy": "Never",
                        "ports": [{"containerPort": 8888}],
                        "env": config.k8s_template.get("env", []),
                        "resources": {
                            "limits": {"cpu": "500m", "memory": "256Mi"}
                        },
                        "readinessProbe": {
                            "httpGet": {"path": "/health", "port": 8888},
                            "initialDelaySeconds": 3,
                            "periodSeconds": 5,
                        },
                    }],
                },
            },
        },
    }


async def _wait_for_ack(spin_id: str, instance_name: str):
    """
    Wait for the new firewall instance to become ready, then send ACK to Commander.
    Retries up to MAX_RETRY times. On exhaustion: notifies Commander.
    """
    import aiohttp

    record = active_spins.get(spin_id)
    if not record:
        return

    deadline = time.time() + ACK_TIMEOUT
    while time.time() < deadline:
        await asyncio.sleep(5)

        # Check if pod is ready
        result = _kubectl(
            "get", "deployment", instance_name,
            "-n", NAMESPACE,
            "-o", "jsonpath={.status.readyReplicas}",
        )
        ready = result.stdout.strip()

        if ready == "1":
            logger.info(f"[SPINNER] Instance {instance_name} is ready. Sending ACK.")
            record.ack_received = True
            record.ack_at = time.time()

            try:
                async with aiohttp.ClientSession() as http:
                    await http.post(
                        ACK_CHANNEL,
                        json={
                            "spin_id": spin_id,
                            "instance_name": instance_name,
                            "config_id": record.config_id,
                            "ack": True,
                            "ready_at": record.ack_at,
                        },
                        timeout=aiohttp.ClientTimeout(total=5),
                    )
            except Exception as e:
                logger.error(f"[SPINNER] ACK send failed: {e}")
            return

    # Timeout exhausted
    record.retry_count += 1
    logger.error(
        f"[SPINNER] ACK timeout for {instance_name} after {ACK_TIMEOUT}s. "
        f"retry={record.retry_count}/{MAX_RETRY}"
    )

    if record.retry_count >= MAX_RETRY:
        try:
            async with aiohttp.ClientSession() as http:
                await http.post(
                    ACK_CHANNEL,
                    json={
                        "spin_id": spin_id,
                        "instance_name": instance_name,
                        "ack": False,
                        "error": "ACK_TIMEOUT_EXHAUSTED",
                        "retries": record.retry_count,
                    },
                    timeout=aiohttp.ClientTimeout(total=5),
                )
        except Exception as e:
            logger.error(f"[SPINNER] Failed to notify Commander of ACK failure: {e}")


# ─── SPIN handler ────────────────────────────────────────────────────────────

async def handle_spin(request: web.Request) -> web.Response:
    """
    Receives SPIN command from Commander.
    Selects best config from library, deploys new firewall instance,
    starts ACK waiter task.
    """
    data = await request.json()
    spin_id       = data.get("spin_id", str(uuid.uuid4()))
    preferred_cfg = data.get("config_id")           # Commander may specify
    known_techniques = data.get("known_techniques", [])  # from global memory

    # Select config: prefer counter-config if available
    config = _select_config(known_techniques, preferred_cfg)
    instance_name = f"mtd-fw-{spin_id[:8]}"

    logger.info(
        f"[SPINNER] SPIN received. spin_id={spin_id} "
        f"config={config.config_id} instance={instance_name}"
    )

    # Build and apply manifest
    manifest = _build_deployment_manifest(instance_name, config)
    manifest_path = f"/tmp/{instance_name}.json"
    with open(manifest_path, "w") as f:
        json.dump(manifest, f)

    result = _kubectl("apply", "-f", manifest_path)
    if result.returncode != 0:
        logger.error(f"[SPINNER] kubectl apply failed: {result.stderr}")
        return web.json_response(
            {"status": "error", "detail": result.stderr}, status=500
        )

    config.use_count += 1
    record = SpinRecord(spin_id=spin_id, config_id=config.config_id, instance_name=instance_name)
    active_spins[spin_id] = record

    # Start ACK waiter in background
    asyncio.create_task(_wait_for_ack(spin_id, instance_name))

    return web.json_response({
        "status": "spinning",
        "spin_id": spin_id,
        "instance_name": instance_name,
        "config_id": config.config_id,
    })


def _select_config(known_techniques: List[str], preferred: Optional[str]) -> FirewallConfig:
    if preferred and preferred in CONFIG_LIBRARY:
        return CONFIG_LIBRARY[preferred]
    # Find counter-config that targets known techniques
    for cfg in CONFIG_LIBRARY.values():
        if any(t in cfg.counter_techniques for t in known_techniques):
            return cfg
    return CONFIG_LIBRARY["default-v1"]


async def handle_rest(request: web.Request) -> web.Response:
    """REST command: spinner returns to idle."""
    logger.info("[SPINNER] REST received — returning to idle.")
    return web.json_response({"status": "resting"})


async def handle_library(request: web.Request) -> web.Response:
    """Debug: list available configs."""
    return web.json_response({
        cfg_id: {
            "name": cfg.name,
            "description": cfg.description,
            "counter_techniques": cfg.counter_techniques,
            "use_count": cfg.use_count,
        }
        for cfg_id, cfg in CONFIG_LIBRARY.items()
    })


async def health(request: web.Request) -> web.Response:
    return web.json_response({
        "status": "alive",
        "role": "spinner",
        "active_spins": len(active_spins),
        "library_size": len(CONFIG_LIBRARY),
    })


def create_app() -> web.Application:
    app = web.Application()
    app.router.add_post("/spin", handle_spin)
    app.router.add_post("/rest", handle_rest)
    app.router.add_get("/library", handle_library)
    app.router.add_get("/health", health)
    return app


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s %(message)s",
    )
    logger.info(f"Spinner starting on port {SPINNER_PORT}")
    web.run_app(create_app(), port=SPINNER_PORT)
