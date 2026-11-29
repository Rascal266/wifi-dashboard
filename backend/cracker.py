"""
Cracking pipeline.

Pipeline:
  capture (.cap handshake  OR  hcxdumptool PMKID .pcapng)
      -> hcxpcapngtool -o <hash>.22000     (hashcat mode 22000)
      -> hashcat -m 22000 <hash> <wordlist>
      -> recovered key surfaced on the dashboard

A single worker thread runs jobs sequentially (hashcat is GPU-bound).
`mock=True` simulates a crack so the whole flow is demoable with no
GPU, no aircrack-ng, and no root.

Authorized use only: crack only handshakes from networks you own or
are explicitly permitted to test.
"""

from __future__ import annotations

import itertools
import json
import os
import queue
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List, Optional


_ids = itertools.count(1)


@dataclass
class CrackJob:
    id: int
    bssid: str
    essid: str
    wordlist: str
    status: str = "queued"            # queued|preparing|running|cracked|exhausted|error
    percent: float = 0.0
    speed: str = ""
    key: Optional[str] = None
    message: str = ""
    hash_file: Optional[str] = None
    cap_file: Optional[str] = None
    created: float = field(default_factory=time.time)


class CrackManager:
    def __init__(self, mock: bool = False) -> None:
        self.mock = mock
        self.jobs: Dict[int, CrackJob] = {}
        self._q: "queue.Queue[int]" = queue.Queue()
        self._worker: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.pmkid_proc: Optional[subprocess.Popen] = None

    # -- submit / query ---------------------------------------------------- #
    def submit(self, bssid: str, essid: str, wordlist: str,
               cap_file: Optional[str] = None,
               hash_file: Optional[str] = None) -> CrackJob:
        job = CrackJob(
            id=next(_ids), bssid=bssid, essid=essid or "(unknown)",
            wordlist=wordlist, cap_file=cap_file, hash_file=hash_file,
        )
        with self._lock:
            self.jobs[job.id] = job
        self._q.put(job.id)
        self._ensure_worker()
        return job

    def snapshot(self) -> List[dict]:
        with self._lock:
            return [asdict(j) for j in sorted(
                self.jobs.values(), key=lambda j: j.created, reverse=True)]

    # -- worker ------------------------------------------------------------ #
    def _ensure_worker(self) -> None:
        if self._worker and self._worker.is_alive():
            return
        self._worker = threading.Thread(target=self._run, daemon=True)
        self._worker.start()

    def _run(self) -> None:
        while True:
            try:
                job_id = self._q.get(timeout=1.0)
            except queue.Empty:
                return  # idle; a new submit restarts the worker
            job = self.jobs.get(job_id)
            if not job:
                continue
            try:
                if self.mock:
                    self._run_mock(job)
                else:
                    self._run_real(job)
            except Exception as e:  # never let the worker die on one job
                job.status = "error"
                job.message = str(e)

    # -- real cracking ----------------------------------------------------- #
    def _run_real(self, job: CrackJob) -> None:
        job.status = "preparing"
        if not job.hash_file:
            job.hash_file = self._to_22000(job)
        if not job.hash_file or not os.path.getsize(job.hash_file):
            job.status = "error"
            job.message = "no crackable hash (no handshake/PMKID captured yet)"
            return
        if not shutil.which("hashcat"):
            job.status = "error"
            job.message = "hashcat not found"
            return
        if not os.path.isfile(job.wordlist):
            job.status = "error"
            job.message = f"wordlist not found: {job.wordlist}"
            return

        outfile = job.hash_file + ".cracked"
        proc = subprocess.Popen(
            [
                "hashcat", "-m", "22000", "-a", "0",
                job.hash_file, job.wordlist,
                "--status", "--status-json", "--status-timer", "2",
                "--outfile-format", "2", "-o", outfile,
                "--potfile-disable",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
        job.status = "running"
        for line in proc.stdout:  # type: ignore[union-attr]
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                st = json.loads(line)
            except json.JSONDecodeError:
                continue
            prog = st.get("progress") or [0, 0]
            if prog[1]:
                job.percent = round(prog[0] / prog[1] * 100, 1)
            devs = st.get("devices") or []
            if devs:
                total = sum(d.get("speed", 0) for d in devs)
                job.speed = _fmt_speed(total)
        proc.wait()

        key = self._read_key(outfile)
        if key:
            job.status, job.key, job.percent = "cracked", key, 100.0
        else:
            job.status = "exhausted"
            job.message = "wordlist exhausted, key not found"

    def _to_22000(self, job: CrackJob) -> Optional[str]:
        """Convert a .cap / .pcapng capture to a hashcat 22000 hash file."""
        if not job.cap_file or not os.path.isfile(job.cap_file):
            return None
        if not shutil.which("hcxpcapngtool"):
            job.message = "hcxpcapngtool not found (install hcxtools)"
            return None
        out = job.cap_file + ".22000"
        subprocess.run(
            ["hcxpcapngtool", "-o", out, job.cap_file],
            capture_output=True, text=True, timeout=60,
        )
        return out if os.path.isfile(out) else None

    @staticmethod
    def _read_key(outfile: str) -> Optional[str]:
        try:
            txt = Path(outfile).read_text(errors="ignore").strip()
        except OSError:
            return None
        return txt.splitlines()[0] if txt else None

    # -- PMKID capture ----------------------------------------------------- #
    def start_pmkid(self, interface: str, out_pcapng: str) -> str:
        """Start hcxdumptool to capture PMKIDs/handshakes to a pcapng."""
        if self.mock:
            return "[mock] PMKID capture running"
        if not shutil.which("hcxdumptool"):
            raise RuntimeError("hcxdumptool not found (install hcxdumptool)")
        self.pmkid_proc = subprocess.Popen(
            ["hcxdumptool", "-i", interface, "-w", out_pcapng],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return f"PMKID capture started on {interface} -> {out_pcapng}"

    def stop_pmkid(self) -> None:
        if self.pmkid_proc and self.pmkid_proc.poll() is None:
            self.pmkid_proc.terminate()
        self.pmkid_proc = None

    # -- mock cracking ----------------------------------------------------- #
    def _run_mock(self, job: CrackJob) -> None:
        job.status = "preparing"
        time.sleep(0.6)
        job.status = "running"
        job.speed = "812.4 kH/s"
        for pct in range(0, 101, 7):
            job.percent = float(min(pct, 100))
            time.sleep(0.25)
            if pct >= 63:          # "find" the key partway through
                job.status = "cracked"
                job.key = self._mock_key(job.wordlist)
                job.percent = 100.0
                return
        job.status = "exhausted"
        job.message = "wordlist exhausted (mock)"

    @staticmethod
    def _mock_key(wordlist: str) -> str:
        try:
            first = Path(wordlist).read_text(errors="ignore").splitlines()
            if first:
                return first[0].strip()
        except OSError:
            pass
        return "hunter2!"


def _fmt_speed(h_per_s: float) -> str:
    for unit in ("H/s", "kH/s", "MH/s", "GH/s"):
        if h_per_s < 1000:
            return f"{h_per_s:.1f} {unit}"
        h_per_s /= 1000
    return f"{h_per_s:.1f} TH/s"
