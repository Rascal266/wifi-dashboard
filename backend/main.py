"""
FastAPI backend + WebSocket feed for the WiFi scan dashboard.

Run:
    sudo uvicorn backend.main:app --host 127.0.0.1 --port 8000
    # then open http://127.0.0.1:8000

Live capture needs Linux, root, and a monitor-mode adapter.
For development without hardware, start a scan with mock=true.
"""

from __future__ import annotations

import asyncio
import contextlib
import subprocess
from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .scanner import ScanManager
from .cracker import CrackManager

app = FastAPI(title="WiFi Scan Dashboard")
scanner = ScanManager()
cracker = CrackManager()

FRONTEND = Path(__file__).resolve().parent.parent / "frontend" / "index.html"


# --------------------------------------------------------------------------- #
# WebSocket broadcast hub
# --------------------------------------------------------------------------- #
class Hub:
    def __init__(self) -> None:
        self.clients: List[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.clients.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        with contextlib.suppress(ValueError):
            self.clients.remove(ws)

    async def broadcast(self, payload: dict) -> None:
        dead = []
        for ws in self.clients:
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


hub = Hub()


async def _pump() -> None:
    """Poll the scanner and push snapshots to all dashboard clients."""
    while True:
        try:
            scanner.poll()
            if hub.clients:
                snap = scanner.snapshot()
                snap["jobs"] = cracker.snapshot()
                await hub.broadcast(snap)
        except Exception:  # keep the loop alive on transient errors
            pass
        await asyncio.sleep(1.0)


@app.on_event("startup")
async def _startup() -> None:
    asyncio.create_task(_pump())


# --------------------------------------------------------------------------- #
# Request models
# --------------------------------------------------------------------------- #
class ScanStart(BaseModel):
    interface: str = "wlan0mon"
    source: str = "mock"          # mock | netsh | airodump


class DeauthReq(BaseModel):
    bssid: str
    client: Optional[str] = None
    count: int = 5


class CrackReq(BaseModel):
    bssid: str
    wordlist: str = "/usr/share/wordlists/rockyou.txt"


class PmkidReq(BaseModel):
    interface: str = "wlan0mon"


class MonReq(BaseModel):
    interface: str = "wlan0"


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@app.get("/", response_class=HTMLResponse)
async def index() -> str:
    return FRONTEND.read_text()


@app.get("/api/interfaces")
async def interfaces() -> dict:
    """List wireless interfaces (best-effort)."""
    try:
        return {"interfaces": scanner.list_interfaces()}
    except Exception:
        return {"interfaces": []}


@app.post("/api/monitor/start")
async def monitor_start(req: MonReq) -> dict:
    try:
        mon = scanner.enable_monitor(req.interface)
    except RuntimeError as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "monitor": mon}


@app.post("/api/monitor/stop")
async def monitor_stop(req: MonReq) -> dict:
    scanner.disable_monitor(req.interface)
    return {"ok": True}


@app.post("/api/scan/start")
async def scan_start(req: ScanStart) -> dict:
    try:
        scanner.start(req.interface, source=req.source)
    except RuntimeError as e:
        return {"ok": False, "error": str(e)}
    cracker.mock = (req.source == "mock")
    return {"ok": True, "running": scanner.running, "source": scanner.source}


@app.post("/api/scan/stop")
async def scan_stop() -> dict:
    scanner.stop()
    return {"ok": True, "running": scanner.running}


@app.post("/api/deauth")
async def deauth(req: DeauthReq) -> dict:
    try:
        msg = scanner.deauth(req.bssid, req.client, req.count)
    except RuntimeError as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "message": msg}


@app.post("/api/handshake/check")
async def handshake_check(req: DeauthReq) -> dict:
    return {"ok": True, "handshake": scanner.check_handshake(req.bssid)}


@app.post("/api/crack/submit")
async def crack_submit(req: CrackReq) -> dict:
    ap = scanner.aps.get(req.bssid)
    essid = ap.essid if ap else ""
    cap = None if cracker.mock else scanner._latest_cap()
    job = cracker.submit(req.bssid, essid, req.wordlist, cap_file=cap)
    return {"ok": True, "job_id": job.id}


@app.get("/api/crack/jobs")
async def crack_jobs() -> dict:
    return {"ok": True, "jobs": cracker.snapshot()}


@app.post("/api/pmkid/start")
async def pmkid_start(req: PmkidReq) -> dict:
    out = f"/tmp/pmkid_{req.interface}.pcapng"
    try:
        msg = cracker.start_pmkid(req.interface, out)
    except RuntimeError as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "message": msg}


@app.post("/api/pmkid/stop")
async def pmkid_stop() -> dict:
    cracker.stop_pmkid()
    return {"ok": True}


@app.websocket("/ws")
async def ws(ws: WebSocket) -> None:
    await hub.connect(ws)
    try:
        snap = scanner.snapshot()
        snap["jobs"] = cracker.snapshot()
        await ws.send_json(snap)
        while True:
            await ws.receive_text()  # keepalive; client never really sends
    except WebSocketDisconnect:
        hub.disconnect(ws)
