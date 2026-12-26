"""
MTD Phase 3 — Shadow Clone
===========================
The brawn of the clone layer.
Handles all traffic, enforces policies, takes the hits. Stateless by design.

On every session, the watchdog computes a suspicion score.
- Score below threshold  → phase session through to the funnel (legitimate path)
- Score at/above threshold → transparently proxy session to sandbox (attacker path)

The attacker believes they are still talking to the clone.
In reality, they are in the sandbox.
"""

import asyncio
import json
import logging
import os
import time
import uuid
from typing import Dict, Optional

from aiohttp import web, ClientSession, ClientTimeout

from scorer import (
    SuspicionScorer,
    SessionSignals,
    ScoringResult,
    build_attacker_signals,
    build_legitimate_signals,
    build_borderline_signals,
    DIVERSION_THRESHOLD,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s %(message)s",
)
logger = logging.getLogger("mtd.clone")

# ─── Config (override via env) ───────────────────────────────────────────────
CLONE_PORT     = int(os.getenv("CLONE_PORT", "8080"))
FUNNEL_URL     = os.getenv("FUNNEL_URL", "http://mtd-funnel:9090")
SANDBOX_URL    = os.getenv("SANDBOX_URL", "http://mtd-sandbox:9191")
OPERATOR_URL   = os.getenv("OPERATOR_URL", "http://mtd-operator:7070")

scorer = SuspicionScorer()

# In-memory session registry (watchdog role for demo purposes)
# In production this would be a separate watchdog process with eBPF
active_sessions: Dict[str, ScoringResult] = {}


# ─── Helpers ─────────────────────────────────────────────────────────────────

async def notify_operator(event: str, payload: dict):
    """Operator is notified of significant events. It never decides — only notifies."""
    try:
        async with ClientSession() as session:
            await session.post(
                f"{OPERATOR_URL}/event",
                json={"event": event, "payload": payload},
                timeout=ClientTimeout(total=2),
            )
    except Exception as e:
        logger.warning(f"Operator unreachable: {e}")


async def proxy_to(target_url: str, request: web.Request, session_id: str) -> web.Response:
    """
    Transparently proxies the request to target_url.
    The caller (attacker or legitimate user) sees no difference.
    """
    try:
        async with ClientSession() as http:
            headers = dict(request.headers)
            headers["X-MTD-Session"] = session_id
            body = await request.read()

            resp = await http.request(
                method=request.method,
                url=f"{target_url}{request.path_qs}",
                headers=headers,
                data=body,
                timeout=ClientTimeout(total=10),
            )
            resp_body = await resp.read()
            return web.Response(
                status=resp.status,
                headers=dict(resp.headers),
                body=resp_body,
            )
    except Exception as e:
        logger.error(f"Proxy error to {target_url}: {e}")
        # Return a plausible-looking error — never reveal the real topology
        return web.Response(status=503, text="Service temporarily unavailable")


# ─── Request handler ─────────────────────────────────────────────────────────

async def handle_request(request: web.Request) -> web.Response:
    session_id = request.headers.get("X-Session-Id", str(uuid.uuid4()))
    client_ip  = request.remote or "unknown"
    path       = request.path

    logger.info(f"[CLONE] Incoming session={session_id} ip={client_ip} path={path}")

    # ── Score the session ──────────────────────────────────
    # In production: watchdog pulls signals from eBPF observations.
    # For demo: derive signal profile from request headers/params.
    signals = _build_signals_from_request(request, session_id)
    result  = scorer.score(signals)
    active_sessions[session_id] = result

    # ── Routing decision ───────────────────────────────────
    if result.diverted:
        logger.warning(
            f"[CLONE] DIVERT session={session_id} score={result.total_score:.4f} "
            f"dominant={result.dominant_signals} → SANDBOX"
        )
        await notify_operator("SESSION_DIVERTED", result.to_dict())

        # Silently proxy to sandbox — attacker sees nothing unusual
        return await proxy_to(SANDBOX_URL, request, session_id)

    else:
        logger.info(
            f"[CLONE] PASS session={session_id} score={result.total_score:.4f} → FUNNEL"
        )
        return await proxy_to(FUNNEL_URL, request, session_id)


def _build_signals_from_request(request: web.Request, session_id: str) -> SessionSignals:
    """
    Demo signal builder: reads X-MTD-Profile header to simulate
    different session types without real network traffic.
    Values: 'attacker' | 'legitimate' | 'borderline'
    In production this is replaced by real eBPF watchdog data.
    """
    profile = request.headers.get("X-MTD-Profile", "legitimate").lower()

    if profile == "attacker":
        return build_attacker_signals(session_id)
    elif profile == "borderline":
        return build_borderline_signals(session_id)
    else:
        return build_legitimate_signals(session_id)


# ─── Health + debug endpoints ─────────────────────────────────────────────────

async def health(request: web.Request) -> web.Response:
    return web.json_response({"status": "alive", "role": "shadow-clone"})


async def sessions(request: web.Request) -> web.Response:
    """Debug: dump all tracked sessions and their scores."""
    return web.json_response(
        {sid: r.to_dict() for sid, r in active_sessions.items()},
        dumps=lambda x: json.dumps(x, indent=2),
    )


# ─── App factory ─────────────────────────────────────────────────────────────

def create_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_get("/_mtd/sessions", sessions)
    # All other traffic goes through the clone handler
    app.router.add_route("*", "/{path_info:.*}", handle_request)
    return app


if __name__ == "__main__":
    logger.info(f"Shadow Clone starting on port {CLONE_PORT}")
    logger.info(f"Funnel: {FUNNEL_URL} | Sandbox: {SANDBOX_URL}")
    logger.info(f"Diversion threshold: {DIVERSION_THRESHOLD}")
    web.run_app(create_app(), port=CLONE_PORT)
