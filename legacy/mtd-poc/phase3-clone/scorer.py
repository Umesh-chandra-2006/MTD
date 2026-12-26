"""
MTD Phase 3 — Weighted Suspicion Scorer
========================================
Implements the 8-parameter scoring model from the architecture doc.
Each session is scored in real time as traffic arrives.
Score crossing the threshold triggers diversion to the sandbox.
"""

from dataclasses import dataclass, field
from typing import Dict, Optional
import time
import logging

logger = logging.getLogger("mtd.scorer")

# ─── Parameter weights (from architecture doc) ──────────────────────────────

WEIGHTS: Dict[str, float] = {
    "port_scanning":          0.35,  # HIGH   — almost never innocent
    "protocol_anomaly":       0.30,  # HIGH   — legitimate traffic doesn't malform packets
    "known_bad_ip":           0.30,  # HIGH   — pre-confirmed hostile source
    "geographic_anomaly":     0.15,  # MEDIUM — different country than all prior sessions
    "failed_auth_attempts":   0.15,  # MEDIUM — repeated failures = credential probing
    "request_rate_anomaly":   0.10,  # MEDIUM — significantly above/below baseline
    "new_device_fingerprint": 0.05,  # LOW    — innocent for users switching devices
    "unusual_access_time":    0.05,  # LOW    — VPN users, shift workers log in at odd hours
}

# Score threshold — crossing this triggers diversion
DIVERSION_THRESHOLD = 0.50


@dataclass
class SessionSignals:
    """
    Raw signals observed for a session.
    Each field is a float in [0.0, 1.0] representing signal strength.
    0.0 = clean signal, 1.0 = maximum suspicion.
    """
    session_id: str
    identity: str

    port_scanning:          float = 0.0
    protocol_anomaly:       float = 0.0
    known_bad_ip:           float = 0.0
    geographic_anomaly:     float = 0.0
    failed_auth_attempts:   float = 0.0
    request_rate_anomaly:   float = 0.0
    new_device_fingerprint: float = 0.0
    unusual_access_time:    float = 0.0

    # Session history context
    prior_legitimate_sessions: int = 0
    first_seen_ts: float = field(default_factory=time.time)


@dataclass
class ScoringResult:
    session_id: str
    identity: str
    total_score: float
    parameter_breakdown: Dict[str, float]
    diverted: bool
    dominant_signals: list
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "identity": self.identity,
            "total_score": round(self.total_score, 4),
            "diverted": self.diverted,
            "dominant_signals": self.dominant_signals,
            "parameter_breakdown": {
                k: round(v, 4) for k, v in self.parameter_breakdown.items()
            },
            "threshold": DIVERSION_THRESHOLD,
            "timestamp": self.timestamp,
        }


class SuspicionScorer:
    """
    Real-time weighted suspicion scorer.
    Called by the clone's watchdog on every scoring event.
    """

    def score(self, signals: SessionSignals) -> ScoringResult:
        breakdown: Dict[str, float] = {}
        total = 0.0

        for param, weight in WEIGHTS.items():
            raw_signal = getattr(signals, param, 0.0)
            contribution = weight * raw_signal
            breakdown[param] = contribution
            total += contribution

        # Cap at 1.0
        total = min(total, 1.0)

        # Dominant signals: contributions that fired above 50% of their max weight
        dominant = [
            param for param, weight in WEIGHTS.items()
            if breakdown[param] > (weight * 0.5)
        ]

        diverted = total >= DIVERSION_THRESHOLD

        result = ScoringResult(
            session_id=signals.session_id,
            identity=signals.identity,
            total_score=total,
            parameter_breakdown=breakdown,
            diverted=diverted,
            dominant_signals=dominant,
        )

        if diverted:
            logger.warning(
                f"[DIVERT] session={signals.session_id} identity={signals.identity} "
                f"score={total:.4f} dominant={dominant}"
            )
        else:
            logger.info(
                f"[PASS]   session={signals.session_id} identity={signals.identity} "
                f"score={total:.4f}"
            )

        return result


# ─── Demo signal builders ────────────────────────────────────────────────────

def build_attacker_signals(session_id: str) -> SessionSignals:
    """
    Simulates an attacker: port scanning, protocol anomalies,
    known bad IP. No legitimate session history.
    """
    return SessionSignals(
        session_id=session_id,
        identity="attacker-01",
        port_scanning=1.0,          # actively scanning
        protocol_anomaly=0.8,       # malformed packets
        known_bad_ip=1.0,           # pre-confirmed hostile
        geographic_anomaly=0.6,     # different country
        failed_auth_attempts=0.7,   # repeated failures
        request_rate_anomaly=0.5,   # above normal cadence
        new_device_fingerprint=0.0,
        unusual_access_time=0.0,
        prior_legitimate_sessions=0,
    )


def build_legitimate_signals(session_id: str) -> SessionSignals:
    """
    Simulates a legitimate returning user: new device (low weight),
    slightly unusual access time (low weight), clean everything else.
    """
    return SessionSignals(
        session_id=session_id,
        identity="user-alice",
        port_scanning=0.0,
        protocol_anomaly=0.0,
        known_bad_ip=0.0,
        geographic_anomaly=0.0,
        failed_auth_attempts=0.0,
        request_rate_anomaly=0.0,
        new_device_fingerprint=1.0,  # new laptop, innocent
        unusual_access_time=0.5,     # late night, but she's a dev
        prior_legitimate_sessions=47,
    )


def build_borderline_signals(session_id: str) -> SessionSignals:
    """
    Simulates a borderline session: VPN user from a new region,
    slightly elevated request rate. No hard signals.
    The lawyer will determine bail.
    """
    return SessionSignals(
        session_id=session_id,
        identity="user-bob",
        port_scanning=0.0,
        protocol_anomaly=0.0,
        known_bad_ip=0.0,
        geographic_anomaly=1.0,     # connecting from a new country (travelling)
        failed_auth_attempts=0.0,
        request_rate_anomaly=0.8,   # burst of requests (catching up on work)
        new_device_fingerprint=0.5,
        unusual_access_time=0.0,
        prior_legitimate_sessions=12,
    )
