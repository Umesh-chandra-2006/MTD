"""
MTD Phase 4 — The Lawyer
=========================
Spawned the moment a session is diverted to the sandbox.
Works in PARALLEL with the live sandbox session — not reactively after lock fires.

Full access to:
  - Suspicion score at diversion
  - Full parameter breakdown
  - Complete session history
  - Diversion timestamp (enforces 15s hard ceiling)

By the time LOCK fires, the bail verdict is already pre-computed.
The lawyer never blocks. The lock never waits.
"""

import asyncio
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

logger = logging.getLogger("mtd.lawyer")

# Hard ceiling: bail must be resolved within 15 seconds of diversion
BAIL_HARD_CEILING_SECONDS = 15


class BailVerdict(str, Enum):
    APPROVED = "APPROVED"   # Innocent. Release and reroute to funnel.
    DENIED   = "DENIED"     # Hostile confirmed. Hold for investigator.
    EXPIRED  = "EXPIRED"    # Ceiling hit. Default to hostile posture.


@dataclass
class BailEvaluation:
    session_id: str
    identity: str
    verdict: BailVerdict
    reasoning: list
    elapsed_seconds: float
    score_at_diversion: float
    dominant_signals: list
    prior_legitimate_sessions: int
    decided_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "identity": self.identity,
            "verdict": self.verdict.value,
            "reasoning": self.reasoning,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "score_at_diversion": round(self.score_at_diversion, 4),
            "dominant_signals": self.dominant_signals,
            "prior_legitimate_sessions": self.prior_legitimate_sessions,
            "decided_at": self.decided_at,
        }


class Lawyer:
    """
    Bail evaluator. Spawned as an asyncio task the moment a session is diverted.
    Evaluates in parallel — never blocks the sandbox session.
    """

    async def evaluate(
        self,
        session_id: str,
        identity: str,
        score_at_diversion: float,
        parameter_breakdown: dict,
        dominant_signals: list,
        prior_legitimate_sessions: int,
        diversion_timestamp: float,
    ) -> BailEvaluation:
        start = time.time()
        reasoning = []

        # ── Hard ceiling enforcement ─────────────────────────
        async def _bail_with_ceiling() -> BailEvaluation:
            nonlocal reasoning

            # ── Rule 1: High-weight signals almost never innocent ──
            hard_signals = {"port_scanning", "protocol_anomaly", "known_bad_ip"}
            fired_hard = [s for s in dominant_signals if s in hard_signals]

            if fired_hard:
                reasoning.append(
                    f"High-weight signals fired: {fired_hard}. "
                    f"These have no innocent explanation for a normal session."
                )
                reasoning.append("Bail DENIED — hostile posture confirmed by signal type.")
                return BailEvaluation(
                    session_id=session_id,
                    identity=identity,
                    verdict=BailVerdict.DENIED,
                    reasoning=reasoning,
                    elapsed_seconds=time.time() - start,
                    score_at_diversion=score_at_diversion,
                    dominant_signals=dominant_signals,
                    prior_legitimate_sessions=prior_legitimate_sessions,
                )

            # ── Rule 2: Barely crossed the threshold + prior sessions ──
            margin = score_at_diversion - 0.50  # how far above threshold
            if margin < 0.10 and prior_legitimate_sessions >= 5:
                reasoning.append(
                    f"Score barely crossed threshold (margin={margin:.4f}). "
                    f"Identity has {prior_legitimate_sessions} prior legitimate sessions."
                )
                reasoning.append(
                    "Low-weight signals (device fingerprint, access time) have innocent "
                    "explanations. Bail APPROVED — likely false positive."
                )
                return BailEvaluation(
                    session_id=session_id,
                    identity=identity,
                    verdict=BailVerdict.APPROVED,
                    reasoning=reasoning,
                    elapsed_seconds=time.time() - start,
                    score_at_diversion=score_at_diversion,
                    dominant_signals=dominant_signals,
                    prior_legitimate_sessions=prior_legitimate_sessions,
                )

            # ── Rule 3: Medium signals, no prior history ──
            if prior_legitimate_sessions == 0:
                reasoning.append(
                    "No prior session history for this identity. "
                    "Cannot establish legitimate baseline."
                )
                reasoning.append("Bail DENIED — thin history is a flag without corroborating trust.")
                return BailEvaluation(
                    session_id=session_id,
                    identity=identity,
                    verdict=BailVerdict.DENIED,
                    reasoning=reasoning,
                    elapsed_seconds=time.time() - start,
                    score_at_diversion=score_at_diversion,
                    dominant_signals=dominant_signals,
                    prior_legitimate_sessions=prior_legitimate_sessions,
                )

            # ── Rule 4: Medium score, some history — give benefit of doubt ──
            if score_at_diversion < 0.65 and prior_legitimate_sessions >= 10:
                reasoning.append(
                    f"Score={score_at_diversion:.4f} is moderate. "
                    f"Identity has {prior_legitimate_sessions} prior sessions — established user."
                )
                reasoning.append(
                    "Geographic anomaly and rate anomaly can both be explained by "
                    "travel + catch-up work burst. Bail APPROVED."
                )
                return BailEvaluation(
                    session_id=session_id,
                    identity=identity,
                    verdict=BailVerdict.APPROVED,
                    reasoning=reasoning,
                    elapsed_seconds=time.time() - start,
                    score_at_diversion=score_at_diversion,
                    dominant_signals=dominant_signals,
                    prior_legitimate_sessions=prior_legitimate_sessions,
                )

            # ── Default: deny ──
            reasoning.append(
                f"No bail criteria met. score={score_at_diversion:.4f} "
                f"prior_sessions={prior_legitimate_sessions}"
            )
            reasoning.append("Bail DENIED — default hostile posture.")
            return BailEvaluation(
                session_id=session_id,
                identity=identity,
                verdict=BailVerdict.DENIED,
                reasoning=reasoning,
                elapsed_seconds=time.time() - start,
                score_at_diversion=score_at_diversion,
                dominant_signals=dominant_signals,
                prior_legitimate_sessions=prior_legitimate_sessions,
            )

        # ── Enforce 15s ceiling with asyncio.wait_for ────────
        try:
            remaining = BAIL_HARD_CEILING_SECONDS - (time.time() - diversion_timestamp)
            if remaining <= 0:
                raise asyncio.TimeoutError()

            result = await asyncio.wait_for(_bail_with_ceiling(), timeout=remaining)

            logger.info(
                f"[LAWYER] session={session_id} verdict={result.verdict.value} "
                f"elapsed={result.elapsed_seconds:.3f}s"
            )
            return result

        except asyncio.TimeoutError:
            elapsed = time.time() - start
            logger.error(
                f"[LAWYER] session={session_id} CEILING HIT at {elapsed:.1f}s — "
                f"defaulting to EXPIRED (hostile posture)"
            )
            return BailEvaluation(
                session_id=session_id,
                identity=identity,
                verdict=BailVerdict.EXPIRED,
                reasoning=["15-second hard ceiling reached. Default to hostile posture."],
                elapsed_seconds=elapsed,
                score_at_diversion=score_at_diversion,
                dominant_signals=dominant_signals,
                prior_legitimate_sessions=prior_legitimate_sessions,
            )


# ─── Lawyer service (HTTP endpoint for Commander/Operator to query) ──────────

import json
from aiohttp import web
import os

LAWYER_PORT = int(os.getenv("LAWYER_PORT", "6060"))

# Pending bail evaluations keyed by session_id
pending: dict = {}
completed: dict = {}

lawyer = Lawyer()


async def handle_diversion(request: web.Request) -> web.Response:
    """
    Called by clone the moment it diverts a session.
    Spawns the bail evaluation as a background task immediately.
    Returns 202 Accepted — the lawyer works asynchronously.
    """
    data = await request.json()
    session_id = data["session_id"]

    logger.info(f"[LAWYER] Bail evaluation started for session={session_id}")
    pending[session_id] = {"started_at": time.time()}

    async def run_eval():
        result = await lawyer.evaluate(
            session_id=session_id,
            identity=data.get("identity", "unknown"),
            score_at_diversion=data.get("total_score", 0.0),
            parameter_breakdown=data.get("parameter_breakdown", {}),
            dominant_signals=data.get("dominant_signals", []),
            prior_legitimate_sessions=data.get("prior_legitimate_sessions", 0),
            diversion_timestamp=data.get("timestamp", time.time()),
        )
        completed[session_id] = result.to_dict()
        pending.pop(session_id, None)
        logger.info(f"[LAWYER] Bail complete: session={session_id} verdict={result.verdict.value}")

    asyncio.create_task(run_eval())
    return web.json_response({"status": "evaluating", "session_id": session_id}, status=202)


async def handle_verdict(request: web.Request) -> web.Response:
    """
    Commander queries this when LOCK fires to get the pre-computed verdict.
    If not yet complete, returns 'pending'.
    """
    session_id = request.match_info["session_id"]

    if session_id in completed:
        return web.json_response(completed[session_id])
    elif session_id in pending:
        return web.json_response({"status": "pending", "session_id": session_id}, status=202)
    else:
        return web.json_response({"status": "not_found", "session_id": session_id}, status=404)


async def health(request: web.Request) -> web.Response:
    return web.json_response({
        "status": "alive",
        "role": "lawyer",
        "pending_evaluations": len(pending),
        "completed_evaluations": len(completed),
    })


def create_app() -> web.Application:
    app = web.Application()
    app.router.add_post("/divert", handle_diversion)
    app.router.add_get("/verdict/{session_id}", handle_verdict)
    app.router.add_get("/health", health)
    return app


if __name__ == "__main__":
    logger.info(f"Lawyer starting on port {LAWYER_PORT}")
    web.run_app(create_app(), port=LAWYER_PORT)
