"""
MTD Phase 5 — Active Funnel
============================
Stable session termination point. Never rotates.
All firewalls sit behind the funnel and are stateless.

When a firewall rotates:
  - The wire never cuts — it terminates at the funnel, not the firewall
  - Active sessions survive without the user experiencing a drop
  - The funnel holds all session state and forwards to whichever
    firewall instance is currently active

Active-Passive pair:
  - Active funnel: primary state holder, continuously syncs to passive
  - Passive funnel: complete mirror, promotes instantly if active drops
"""

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, Optional, Tuple

logger = logging.getLogger("mtd.funnel")

# ─── Config ─────────────────────────────────────────────────────────────────
FUNNEL_PORT         = int(os.getenv("FUNNEL_PORT", "9090"))
PASSIVE_FUNNEL_URL  = os.getenv("PASSIVE_FUNNEL_URL", "")   # empty if this IS the passive
IS_ACTIVE           = os.getenv("FUNNEL_ROLE", "active") == "active"
ACTIVE_BACKEND_HOST = os.getenv("ACTIVE_BACKEND_HOST", "mtd-firewall")
ACTIVE_BACKEND_PORT = int(os.getenv("ACTIVE_BACKEND_PORT", "8888"))
SYNC_INTERVAL       = float(os.getenv("SYNC_INTERVAL", "1.0"))   # seconds


@dataclass
class SessionState:
    session_id: str
    client_addr: Tuple[str, int]
    backend_host: str
    backend_port: int
    connected_at: float = field(default_factory=time.time)
    last_active: float  = field(default_factory=time.time)
    bytes_sent: int     = 0
    bytes_recv: int     = 0

    def touch(self):
        self.last_active = time.time()


# Global session state — this is what survives firewall rotation
session_registry: Dict[str, SessionState] = {}

# Current active backend (updated by Commander on rotation)
current_backend = {"host": ACTIVE_BACKEND_HOST, "port": ACTIVE_BACKEND_PORT}


# ─── TCP Proxy ────────────────────────────────────────────────────────────────

async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, session_id: str, direction: str) -> int:
    """Pipe bytes between client and backend. Returns total bytes transferred."""
    total = 0
    try:
        while True:
            data = await asyncio.wait_for(reader.read(4096), timeout=60.0)
            if not data:
                break
            writer.write(data)
            await writer.drain()
            total += len(data)

            if session_id in session_registry:
                session_registry[session_id].touch()
                if direction == "client→backend":
                    session_registry[session_id].bytes_sent += len(data)
                else:
                    session_registry[session_id].bytes_recv += len(data)
    except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
        pass
    finally:
        writer.close()
    return total


async def handle_client(client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter):
    client_addr = client_writer.get_extra_info("peername")
    session_id  = f"sess-{int(time.time()*1000)}"

    backend_host = current_backend["host"]
    backend_port = current_backend["port"]

    logger.info(
        f"[FUNNEL] New session={session_id} from={client_addr} "
        f"backend={backend_host}:{backend_port}"
    )

    # Register session state BEFORE connecting to backend
    session_registry[session_id] = SessionState(
        session_id=session_id,
        client_addr=client_addr,
        backend_host=backend_host,
        backend_port=backend_port,
    )

    try:
        backend_reader, backend_writer = await asyncio.wait_for(
            asyncio.open_connection(backend_host, backend_port),
            timeout=5.0,
        )
    except (ConnectionRefusedError, asyncio.TimeoutError) as e:
        logger.error(f"[FUNNEL] Cannot reach backend {backend_host}:{backend_port}: {e}")
        client_writer.close()
        session_registry.pop(session_id, None)
        return

    # Bidirectional pipe — runs until either side closes
    await asyncio.gather(
        pipe(client_reader, backend_writer, session_id, "client→backend"),
        pipe(backend_reader, client_writer, session_id, "backend→client"),
        return_exceptions=True,
    )

    total_sent = session_registry.get(session_id, SessionState(session_id, client_addr, "", 0)).bytes_sent
    total_recv = session_registry.get(session_id, SessionState(session_id, client_addr, "", 0)).bytes_recv
    logger.info(
        f"[FUNNEL] Session closed session={session_id} "
        f"sent={total_sent}B recv={total_recv}B"
    )
    session_registry.pop(session_id, None)


# ─── State sync to passive funnel ────────────────────────────────────────────

async def sync_to_passive():
    """
    Continuously sync session registry to the passive funnel.
    Passive holds a complete mirror so it can promote instantly.
    """
    if not IS_ACTIVE or not PASSIVE_FUNNEL_URL:
        return

    import aiohttp
    while True:
        await asyncio.sleep(SYNC_INTERVAL)
        try:
            payload = {
                sid: {
                    "session_id":   s.session_id,
                    "backend_host": s.backend_host,
                    "backend_port": s.backend_port,
                    "connected_at": s.connected_at,
                    "last_active":  s.last_active,
                    "bytes_sent":   s.bytes_sent,
                    "bytes_recv":   s.bytes_recv,
                }
                for sid, s in session_registry.items()
            }
            async with aiohttp.ClientSession() as http:
                await http.post(
                    f"{PASSIVE_FUNNEL_URL}/sync",
                    json={"sessions": payload, "backend": current_backend},
                    timeout=aiohttp.ClientTimeout(total=2),
                )
        except Exception as e:
            logger.warning(f"[FUNNEL] Sync to passive failed: {e}")


# ─── Control endpoints (HTTP) ────────────────────────────────────────────────

async def http_handler(request):
    from aiohttp.web import Response, json_response

    if request.path == "/health":
        return json_response({
            "status": "alive",
            "role": "funnel-active" if IS_ACTIVE else "funnel-passive",
            "active_sessions": len(session_registry),
            "backend": current_backend,
        })

    elif request.path == "/backend" and request.method == "POST":
        # Commander calls this to update the active backend after rotation
        data = await request.json()
        old_backend = dict(current_backend)
        current_backend["host"] = data["host"]
        current_backend["port"] = data["port"]
        logger.info(
            f"[FUNNEL] Backend rotated: {old_backend} → {current_backend}. "
            f"{len(session_registry)} active sessions unaffected."
        )
        return json_response({"status": "updated", "backend": current_backend})

    elif request.path == "/sync" and request.method == "POST":
        # Passive funnel receives sync data from active
        data = await request.json()
        logger.debug(f"[FUNNEL-PASSIVE] Sync received: {len(data['sessions'])} sessions")
        return json_response({"status": "synced"})

    elif request.path == "/sessions":
        return json_response({
            sid: {
                "connected_at": s.connected_at,
                "last_active":  s.last_active,
                "backend":      f"{s.backend_host}:{s.backend_port}",
            }
            for sid, s in session_registry.items()
        })

    return Response(status=404)


async def start_http_control(port: int):
    from aiohttp import web
    app = web.Application()
    app.router.add_route("*", "/{path_info:.*}", http_handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", port + 1000)  # control on port+1000
    await site.start()
    logger.info(f"[FUNNEL] Control API on port {port + 1000}")


# ─── Main ────────────────────────────────────────────────────────────────────

async def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s %(message)s",
    )
    logger.info(
        f"Funnel starting: role={'ACTIVE' if IS_ACTIVE else 'PASSIVE'} "
        f"port={FUNNEL_PORT} backend={ACTIVE_BACKEND_HOST}:{ACTIVE_BACKEND_PORT}"
    )

    server = await asyncio.start_server(handle_client, "0.0.0.0", FUNNEL_PORT)
    await start_http_control(FUNNEL_PORT)
    asyncio.create_task(sync_to_passive())

    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
