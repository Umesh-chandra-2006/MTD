"""
MTD Phase 6 — Commander
========================
Mid-tier operational authority. Shields Central from operational noise.
Handles all routine decisions autonomously under a time-limited Central token.

Autonomous responsibilities:
  - Dispatch investigator on failure events
  - Issue SPIN and REST to the spinner
  - Decommission oldest tarpitting wall after new wall ACK confirmed
  - Track wave position: active, warm, tarpitting
  - Route bail-out confirmation from the lawyer
  - Pre-emptive warm-up when suspicious traffic is diverted
  - Token renewal at 80% of window

Escalates to Central for:
  - Inconclusive investigator verdict
  - Spinner library exhausted
  - Multi-vector simultaneous attack
  - Token renewal failure
  - ACK never arrives after N retries
"""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional

from aiohttp import web, ClientSession, ClientTimeout

logger = logging.getLogger("mtd.commander")

COMMANDER_PORT = int(os.getenv("COMMANDER_PORT", "4040"))
SPINNER_URL    = os.getenv("SPINNER_URL", "http://mtd-spinner:5050")
LAWYER_URL     = os.getenv("LAWYER_URL", "http://mtd-lawyer:6060")
OPERATOR_URL   = os.getenv("OPERATOR_URL", "http://mtd-operator:7070")
FUNNEL_URL     = os.getenv("FUNNEL_CONTROL_URL", "http://mtd-funnel:10090")
CENTRAL_URL    = os.getenv("CENTRAL_URL", "http://mtd-central:3030")

MAX_WAVE_SIZE  = int(os.getenv("MAX_WAVE_SIZE", "3"))   # active + warm + tarpitting
TOKEN_SECRET   = os.getenv("TOKEN_SECRET", "mtd-demo-secret-replace-in-prod")
TOKEN_TTL      = int(os.getenv("TOKEN_TTL_SECONDS", "300"))  # 5 minutes
RENEW_AT       = 0.80  # renew at 80% of TTL elapsed


# ─── Wave model ───────────────────────────────────────────────────────────────

class InstanceState(str, Enum):
    WARM      = "warm"        # deployed, waiting
    ACTIVE    = "active"      # current real firewall
    TARPITTING= "tarpitting"  # breached, still alive, logging attacker
    DEAD      = "dead"        # decommissioned


@dataclass
class FirewallInstance:
    instance_name: str
    config_id: str
    state: InstanceState
    spin_id: str
    deployed_at: float = field(default_factory=time.time)
    breached_at: Optional[float] = None
    decommissioned_at: Optional[float] = None


wave: List[FirewallInstance] = []
pending_acks: Dict[str, str] = {}  # spin_id → instance_name


# ─── Token management ─────────────────────────────────────────────────────────

@dataclass
class CommanderToken:
    token_id: str
    issued_at: float
    expires_at: float
    hmac_sig: str


current_token: Optional[CommanderToken] = None


def _generate_token() -> CommanderToken:
    token_id   = str(uuid.uuid4())
    issued_at  = time.time()
    expires_at = issued_at + TOKEN_TTL
    payload    = f"{token_id}:{issued_at}:{expires_at}"
    sig        = hmac.new(TOKEN_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return CommanderToken(token_id=token_id, issued_at=issued_at, expires_at=expires_at, hmac_sig=sig)


def _token_valid(token: CommanderToken) -> bool:
    if time.time() > token.expires_at:
        return False
    payload = f"{token.token_id}:{token.issued_at}:{token.expires_at}"
    expected = hmac.new(TOKEN_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(token.hmac_sig, expected)


async def token_renewal_loop():
    global current_token
    current_token = _generate_token()
    logger.info(f"[COMMANDER] Initial token issued: {current_token.token_id[:8]}...")

    while True:
        remaining = current_token.expires_at - time.time()
        renew_in  = remaining - (TOKEN_TTL * (1 - RENEW_AT))
        if renew_in > 0:
            await asyncio.sleep(renew_in)

        logger.info("[COMMANDER] Renewing token at 80% elapsed...")
        try:
            # In production: request new token from Central
            # For demo: self-renew
            current_token = _generate_token()
            logger.info(f"[COMMANDER] Token renewed: {current_token.token_id[:8]}...")
        except Exception as e:
            logger.error(f"[COMMANDER] Token renewal failed: {e}")
            await _escalate_to_central("TOKEN_RENEWAL_FAILED", {"error": str(e)})


# ─── Core operations ──────────────────────────────────────────────────────────

async def _post(url: str, payload: dict, timeout: float = 5.0) -> Optional[dict]:
    try:
        async with ClientSession() as http:
            resp = await http.post(url, json=payload, timeout=ClientTimeout(total=timeout))
            return await resp.json()
    except Exception as e:
        logger.error(f"[COMMANDER] POST {url} failed: {e}")
        return None


async def _spin_new_instance(known_techniques: List[str] = []) -> Optional[str]:
    """Issue SPIN to the spinner. Returns spin_id or None."""
    spin_id = str(uuid.uuid4())
    result  = await _post(f"{SPINNER_URL}/spin", {
        "spin_id": spin_id,
        "known_techniques": known_techniques,
    })
    if result and result.get("status") == "spinning":
        logger.info(f"[COMMANDER] SPIN issued: spin_id={spin_id}")
        return spin_id
    logger.error("[COMMANDER] Spinner rejected SPIN command")
    return None


async def _decommission_oldest_tarpitting():
    """Remove oldest tarpitting instance after new wall is confirmed live."""
    tarpitting = [i for i in wave if i.state == InstanceState.TARPITTING]
    if not tarpitting:
        return
    oldest = min(tarpitting, key=lambda i: i.breached_at or 0)
    logger.info(f"[COMMANDER] Decommissioning tarpit: {oldest.instance_name}")
    oldest.state              = InstanceState.DEAD
    oldest.decommissioned_at  = time.time()
    # kubectl delete in background
    asyncio.create_task(_kubectl_delete(oldest.instance_name))


async def _kubectl_delete(instance_name: str):
    import subprocess
    subprocess.run(
        ["kubectl", "delete", "deployment", instance_name, "-n", "mtd-system"],
        capture_output=True, timeout=15,
    )


async def _escalate_to_central(reason: str, payload: dict):
    logger.warning(f"[COMMANDER] Escalating to Central: {reason}")
    await _post(f"{CENTRAL_URL}/escalate", {"reason": reason, "payload": payload})


# ─── Event handlers ───────────────────────────────────────────────────────────

async def handle_event(request: web.Request) -> web.Response:
    """
    Operator posts events here. Commander decides what to do.
    Events: SESSION_DIVERTED, LOCK_FIRED, CLONE_BREACHED, CLONE_SILENT, etc.
    """
    data  = await request.json()
    event = data.get("event")
    payload = data.get("payload", {})

    logger.info(f"[COMMANDER] Event received: {event}")

    if event == "SESSION_DIVERTED":
        # Pre-emptive warm-up: start spinning before breach is confirmed
        session_id = payload.get("session_id")
        techniques = payload.get("dominant_signals", [])
        logger.info(f"[COMMANDER] Pre-emptive warm-up triggered by diversion of session={session_id}")
        await _spin_new_instance(known_techniques=techniques)

    elif event == "LOCK_FIRED":
        session_id = payload.get("session_id")
        # Query lawyer for pre-computed verdict
        try:
            async with ClientSession() as http:
                resp = await http.get(
                    f"{LAWYER_URL}/verdict/{session_id}",
                    timeout=ClientTimeout(total=3),
                )
                verdict_data = await resp.json()

            verdict = verdict_data.get("verdict")
            logger.info(f"[COMMANDER] Lawyer verdict for session={session_id}: {verdict}")

            if verdict == "APPROVED":
                logger.info(f"[COMMANDER] False positive — releasing session={session_id}")
                await _post(f"{FUNNEL_URL}/release", {"session_id": session_id})
            else:
                # Hostile confirmed — promote warm to active
                logger.warning(f"[COMMANDER] Breach confirmed. Promoting warm instance.")
                await _promote_warm_to_active()

        except Exception as e:
            logger.error(f"[COMMANDER] Lawyer query failed: {e}")
            await _escalate_to_central("LAWYER_UNREACHABLE", {"session_id": session_id})

    elif event == "CLONE_BREACHED":
        logger.warning("[COMMANDER] Clone breached. Marking tarpitting, promoting warm.")
        await _on_clone_breached()

    elif event == "CLONE_SILENT":
        logger.error("[COMMANDER] Clone silent (crash). Investigating.")
        # In full impl: dispatch investigator
        await _promote_warm_to_active()

    return web.json_response({"status": "handled", "event": event})


async def _promote_warm_to_active():
    warm = next((i for i in wave if i.state == InstanceState.WARM), None)
    active = next((i for i in wave if i.state == InstanceState.ACTIVE), None)

    if active:
        active.state      = InstanceState.TARPITTING
        active.breached_at = time.time()
        logger.info(f"[COMMANDER] {active.instance_name} → TARPITTING")

    if warm:
        warm.state = InstanceState.ACTIVE
        logger.info(f"[COMMANDER] {warm.instance_name} → ACTIVE")
        # Update funnel to point at new active instance
        await _post(f"{FUNNEL_URL}/backend", {
            "host": warm.instance_name,
            "port": 8888,
        })
        # Decommission oldest tarpit if at cap
        if len([i for i in wave if i.state != InstanceState.DEAD]) >= MAX_WAVE_SIZE:
            await _decommission_oldest_tarpitting()
    else:
        logger.error("[COMMANDER] No warm instance available. Escalating to Central.")
        await _escalate_to_central("NO_WARM_INSTANCE", {"wave": [i.instance_name for i in wave]})


async def _on_clone_breached():
    await _promote_warm_to_active()


async def handle_ack(request: web.Request) -> web.Response:
    """Receives ACK from spinner when a new firewall instance is confirmed live."""
    data         = await request.json()
    spin_id      = data.get("spin_id")
    ack          = data.get("ack", False)
    instance_name = data.get("instance_name")

    if not ack:
        error = data.get("error")
        retries = data.get("retries", 0)
        logger.error(f"[COMMANDER] ACK failed: spin_id={spin_id} error={error} retries={retries}")
        if retries >= 3:
            await _escalate_to_central("ACK_EXHAUSTED", {"spin_id": spin_id, "error": error})
        return web.json_response({"status": "ack_failed"})

    logger.info(f"[COMMANDER] ACK received: spin_id={spin_id} instance={instance_name}")

    # Register new instance as WARM in wave
    wave.append(FirewallInstance(
        instance_name=instance_name,
        config_id=data.get("config_id", "unknown"),
        state=InstanceState.WARM,
        spin_id=spin_id,
    ))
    logger.info(f"[COMMANDER] {instance_name} → WARM. Wave size: {len(wave)}")

    return web.json_response({"status": "ack_received"})


async def handle_wave_status(request: web.Request) -> web.Response:
    return web.json_response([
        {
            "instance": i.instance_name,
            "state":    i.state.value,
            "config":   i.config_id,
            "age_s":    round(time.time() - i.deployed_at, 1),
        }
        for i in wave if i.state != InstanceState.DEAD
    ])


async def health(request: web.Request) -> web.Response:
    return web.json_response({
        "status": "alive",
        "role":   "commander",
        "token":  current_token.token_id[:8] + "..." if current_token else None,
        "token_valid": _token_valid(current_token) if current_token else False,
        "wave_size": len([i for i in wave if i.state != InstanceState.DEAD]),
    })


def create_app() -> web.Application:
    app = web.Application()
    app.router.add_post("/event", handle_event)
    app.router.add_post("/ack",   handle_ack)
    app.router.add_get("/wave",   handle_wave_status)
    app.router.add_get("/health", health)
    return app


async def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s %(message)s",
    )
    logger.info(f"Commander starting on port {COMMANDER_PORT}")
    asyncio.create_task(token_renewal_loop())
    runner = web.AppRunner(create_app())
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", COMMANDER_PORT)
    await site.start()
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
