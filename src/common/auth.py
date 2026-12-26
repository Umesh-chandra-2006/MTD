"""Signatures for internal calls, session cookies and device tokens."""
import hashlib, hmac


def mac(key: bytes, *parts) -> str:
    # Length prefixes stop two different part lists from producing the same message.
    msg = b"".join(len(b).to_bytes(4, "big") + b for b in (p if isinstance(p, bytes) else str(p).encode() for p in parts))
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def sign(key, method, path, body: bytes, now: float) -> str:
    return f"{now:.3f}:{mac(key, 'call', method, path, body, f'{now:.3f}')}"


def verify(key, method, path, body: bytes, header, now: float, skew=30.0) -> bool:
    try:
        t, m = (header or "").split(":", 1)
        fresh = abs(now - float(t)) <= skew
    except ValueError:
        return False
    return fresh and hmac.compare_digest(m, mac(key, "call", method, path, body, t))


def token(key, kind, value) -> str:
    return f"{value}.{mac(key, kind, value)[:32]}"


def untoken(key, kind, tok):
    value, _, m = (tok or "").rpartition(".")
    return value if value and hmac.compare_digest(m.encode(), mac(key, kind, value)[:32].encode()) else None
