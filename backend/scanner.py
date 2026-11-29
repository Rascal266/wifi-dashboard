"""
Wireless scan engine.

Wraps the aircrack-ng suite the way wifite does:
  - airmon-ng   -> enable monitor mode
  - airodump-ng -> scan; we tail its live CSV output
  - aireplay-ng -> targeted deauth (to force handshakes)
  - aircrack-ng -> quick handshake-present check on the capture

A `mock` mode generates synthetic access points so the dashboard
can be developed and demoed with no wireless hardware and no root.
"""

from __future__ import annotations

import csv
import io
import os
import random
import re
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List, Optional


# --------------------------------------------------------------------------- #
# Data models
# --------------------------------------------------------------------------- #
@dataclass
class AccessPoint:
    bssid: str
    essid: str = ""
    channel: str = ""
    power: int = -100
    privacy: str = ""
    cipher: str = ""
    auth: str = ""
    beacons: int = 0
    data: int = 0
    clients: int = 0
    handshake: bool = False
    first_seen: str = ""
    last_seen: str = ""


@dataclass
class Client:
    mac: str
    bssid: str = "(not associated)"
    power: int = -100
    packets: int = 0
    probes: str = ""


# --------------------------------------------------------------------------- #
# airodump-ng CSV parsing
# --------------------------------------------------------------------------- #
def parse_airodump_csv(text: str):
    """Return (aps: dict[bssid]->AccessPoint, clients: dict[mac]->Client).

    airodump-ng rewrites `<prefix>-01.csv` continuously. It has two
    CSV blocks: access points, a blank line, then stations (clients).
    """
    ap_lines: List[str] = []
    client_lines: List[str] = []
    section: Optional[str] = None

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("BSSID,"):
            section = "ap"
            continue
        if line.startswith("Station MAC,"):
            section = "client"
            continue
        if section == "ap":
            ap_lines.append(raw)
        elif section == "client":
            client_lines.append(raw)

    aps: Dict[str, AccessPoint] = {}
    for row in csv.reader(io.StringIO("\n".join(ap_lines))):
        cells = [c.strip() for c in row]
        if len(cells) < 14 or not cells[0]:
            continue
        try:
            aps[cells[0]] = AccessPoint(
                bssid=cells[0],
                first_seen=cells[1],
                last_seen=cells[2],
                channel=cells[3],
                privacy=cells[5],
                cipher=cells[6],
                auth=cells[7],
                power=_to_int(cells[8], -100),
                beacons=_to_int(cells[9], 0),
                data=_to_int(cells[10], 0),
                essid=cells[13] or "(hidden)",
            )
        except (IndexError, ValueError):
            continue

    clients: Dict[str, Client] = {}
    for row in csv.reader(io.StringIO("\n".join(client_lines))):
        cells = [c.strip() for c in row]
        if len(cells) < 6 or not cells[0]:
            continue
        bssid = cells[5]
        clients[cells[0]] = Client(
            mac=cells[0],
            bssid=bssid,
            power=_to_int(cells[3], -100),
            packets=_to_int(cells[4], 0),
            probes=cells[6] if len(cells) > 6 else "",
        )
        if bssid in aps:
            aps[bssid].clients += 1

    return aps, clients


def parse_netsh(text: str) -> Dict[str, AccessPoint]:
    """Parse `netsh wlan show networks mode=bssid` output into APs.

    Windows reports signal as a percentage; we approximate dBm as
    (pct / 2) - 100, the standard conversion.
    """
    import re

    aps: Dict[str, AccessPoint] = {}
    ssid = ""
    auth = ""
    cipher = ""
    current: Optional[AccessPoint] = None

    auth_map = {
        "Open": "OPN", "WEP": "WEP",
        "WPA-Personal": "WPA", "WPA2-Personal": "WPA2",
        "WPA3-Personal": "WPA3", "WPA3-SAE": "WPA3",
        "WPA2-Enterprise": "WPA2", "WPA3-Enterprise": "WPA3",
    }

    def label(a: str) -> str:
        return auth_map.get(a.strip(), a.strip() or "OPN")

    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line)
        if m:
            ssid = m.group(1).strip() or "(hidden)"
            continue
        if line.startswith("Authentication"):
            auth = line.split(":", 1)[1].strip()
            continue
        if line.startswith("Encryption"):
            cipher = line.split(":", 1)[1].strip()
            continue
        m = re.match(r"^BSSID\s+\d+\s*:\s*([0-9A-Fa-f:]{17})$", line)
        if m:
            bssid = m.group(1).lower()
            current = AccessPoint(
                bssid=bssid, essid=ssid, privacy=label(auth),
                cipher=cipher, auth="PSK" if "Personal" in auth else "",
            )
            aps[bssid] = current
            continue
        if current is None:
            continue
        m = re.match(r"^Signal\s*:\s*(\d+)%", line)
        if m:
            current.power = int(int(m.group(1)) / 2) - 100
            continue
        m = re.match(r"^Channel\s*:\s*(\d+)", line)
        if m:
            current.channel = m.group(1)
            continue

    return aps


def _to_int(value: str, default: int) -> int:
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


# --------------------------------------------------------------------------- #
# Scan manager
# --------------------------------------------------------------------------- #
class ScanManager:
    def __init__(self) -> None:
        self.interface: Optional[str] = None
        self.mock: bool = False
        self.source: str = "mock"          # mock | netsh | airodump
        self.running: bool = False
        self.proc: Optional[subprocess.Popen] = None
        self.workdir: Optional[str] = None
        self.prefix: Optional[str] = None
        self.aps: Dict[str, AccessPoint] = {}
        self.clients: Dict[str, Client] = {}
        self._mock_seed = 0

    # -- lifecycle --------------------------------------------------------- #
    def start(self, interface: str, source: str = "mock") -> None:
        if self.running:
            return
        self.interface = interface
        self.source = source
        self.mock = (source == "mock")
        self.aps.clear()
        self.clients.clear()
        self.running = True

        if source in ("mock", "netsh"):
            # mock generates data in poll(); netsh runs `netsh` on each poll()
            return

        if not shutil.which("airodump-ng"):
            raise RuntimeError(
                "airodump-ng not found. Install aircrack-ng, or start in mock mode."
            )

        self.workdir = tempfile.mkdtemp(prefix="wifiscan_")
        self.prefix = os.path.join(self.workdir, "scan")
        self.proc = subprocess.Popen(
            [
                "airodump-ng",
                "--output-format", "csv",
                "--write", self.prefix,
                "--write-interval", "1",
                interface,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def stop(self) -> None:
        self.running = False
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGINT)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None
        if self.workdir and os.path.isdir(self.workdir):
            shutil.rmtree(self.workdir, ignore_errors=True)
        self.workdir = None
        self.prefix = None

    # -- polling ----------------------------------------------------------- #
    def poll(self) -> None:
        """Refresh self.aps / self.clients from the latest airodump CSV."""
        if not self.running:
            return
        if self.source == "mock":
            self._poll_mock()
            return
        if self.source == "netsh":
            self._poll_netsh()
            return
        csv_path = self._latest_csv()
        if not csv_path:
            return
        try:
            text = Path(csv_path).read_text(errors="ignore")
        except OSError:
            return
        aps, clients = parse_airodump_csv(text)
        # preserve handshake flags across refreshes
        for bssid, ap in aps.items():
            if bssid in self.aps:
                ap.handshake = self.aps[bssid].handshake
        self.aps = aps
        self.clients = clients

    def _latest_csv(self) -> Optional[str]:
        if not self.prefix:
            return None
        candidates = sorted(Path(self.workdir).glob("scan-*.csv"))
        return str(candidates[-1]) if candidates else None

    # -- handshake check --------------------------------------------------- #
    def check_handshake(self, bssid: str) -> bool:
        """Quick check that the capture holds a handshake for `bssid`."""
        if self.mock:
            self.aps.get(bssid) and setattr(self.aps[bssid], "handshake", True)
            return bssid in self.aps
        cap = self._latest_cap()
        if not cap or not shutil.which("aircrack-ng"):
            return False
        out = subprocess.run(
            ["aircrack-ng", cap],
            capture_output=True, text=True, timeout=30,
        ).stdout
        caught = bssid.lower() in out.lower() and "1 handshake" in out
        if caught and bssid in self.aps:
            self.aps[bssid].handshake = True
        return caught

    def _latest_cap(self) -> Optional[str]:
        if not self.prefix:
            return None
        caps = sorted(Path(self.workdir).glob("scan-*.cap"))
        return str(caps[-1]) if caps else None

    # -- deauth ------------------------------------------------------------ #
    def deauth(self, bssid: str, client: Optional[str] = None, count: int = 5) -> str:
        """Send deauth frames to force a handshake. Authorized targets only."""
        if self.mock:
            return f"[mock] sent {count} deauth frames to {bssid}"
        if not shutil.which("aireplay-ng"):
            raise RuntimeError("aireplay-ng not found (install aircrack-ng).")
        cmd = ["aireplay-ng", "--deauth", str(count), "-a", bssid]
        if client:
            cmd += ["-c", client]
        cmd.append(self.interface)
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return f"sent {count} deauth frames to {bssid}" + (f" / {client}" if client else "")

    # -- snapshot for the dashboard --------------------------------------- #
    def snapshot(self) -> dict:
        return {
            "running": self.running,
            "mock": self.mock,
            "interface": self.interface,
            "aps": [asdict(a) for a in sorted(
                self.aps.values(), key=lambda a: a.power, reverse=True)],
            "clients": [asdict(c) for c in self.clients.values()],
        }

    # -- interfaces & monitor mode (Linux / Kali) -------------------------- #
    @staticmethod
    def list_interfaces() -> List[str]:
        if not shutil.which("iw"):
            return []
        out = subprocess.run(["iw", "dev"], capture_output=True, text=True).stdout
        return re.findall(r"Interface\s+(\S+)", out)

    @staticmethod
    def _monitor_iface() -> Optional[str]:
        """Return the first interface currently in monitor mode, if any."""
        out = subprocess.run(["iw", "dev"], capture_output=True, text=True).stdout
        cur = None
        for line in out.splitlines():
            m = re.search(r"Interface\s+(\S+)", line)
            if m:
                cur = m.group(1)
            if "type monitor" in line and cur:
                return cur
        return None

    def enable_monitor(self, interface: str) -> str:
        """airmon-ng: kill interfering processes and put the card in monitor mode."""
        if not shutil.which("airmon-ng"):
            raise RuntimeError("airmon-ng not found (sudo apt install aircrack-ng)")
        subprocess.run(["airmon-ng", "check", "kill"], capture_output=True, text=True)
        subprocess.run(["airmon-ng", "start", interface], capture_output=True, text=True)
        mon = self._monitor_iface() or f"{interface}mon"
        return mon

    def disable_monitor(self, interface: str) -> None:
        if shutil.which("airmon-ng"):
            subprocess.run(["airmon-ng", "stop", interface], capture_output=True)
        subprocess.run(["systemctl", "restart", "NetworkManager"], capture_output=True)

    # -- Windows native scan (netsh) --------------------------------------- #
    def _poll_netsh(self) -> None:
        """Passive scan of visible networks via Windows `netsh`.

        Real SSIDs/BSSIDs/signal/channel/encryption — no monitor mode,
        so no capture/deauth/handshake/cracking (those need Linux).
        """
        try:
            out = subprocess.run(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
                capture_output=True, text=True, timeout=15,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return
        self.aps = parse_netsh(out)

    # -- mock data --------------------------------------------------------- #
    def _poll_mock(self) -> None:
        if not self.aps:
            samples = [
                ("00:11:22:AA:BB:01", "HomeNet-5G", "36", "WPA2", "CCMP", "PSK"),
                ("00:11:22:AA:BB:02", "OfficeGuest", "6", "WPA2", "CCMP", "MGT"),
                ("00:11:22:AA:BB:03", "cafe_free", "11", "OPN", "", ""),
                ("00:11:22:AA:BB:04", "(hidden)", "1", "WPA2", "CCMP", "PSK"),
                ("00:11:22:AA:BB:05", "NETGEAR-legacy", "9", "WEP", "WEP", ""),
            ]
            for bssid, essid, ch, priv, cipher, auth in samples:
                self.aps[bssid] = AccessPoint(
                    bssid=bssid, essid=essid, channel=ch, privacy=priv,
                    cipher=cipher, auth=auth, power=random.randint(-80, -40),
                    clients=random.randint(0, 4),
                )
        self._mock_seed += 1
        for ap in self.aps.values():
            ap.power = max(-90, min(-30, ap.power + random.randint(-3, 3)))
            ap.beacons += random.randint(1, 20)
            ap.data += random.randint(0, 50)
