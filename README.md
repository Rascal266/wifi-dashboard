# WiFi Scan Dashboard

A wifite-style wireless auditing tool with a live web dashboard.
FastAPI backend wraps the aircrack-ng suite; a WebSocket pushes
discovered access points and clients to the browser in real time.

> **Authorized use only.** Run this only against networks you own or
> have explicit written permission to test. Capturing or deauthing
> other people's networks is illegal in most jurisdictions.

## What it does

- **Scan** — runs `airodump-ng`, tails its live CSV, parses APs + clients
- **Dashboard** — sortable live AP table (signal, channel, encryption,
  clients, data, handshake flag), dark terminal theme
- **Deauth** — targeted `aireplay-ng` deauth to force a WPA handshake
- **Handshake check** — quick `aircrack-ng` check that a capture holds a handshake
- **PMKID capture** — `hcxdumptool` to a pcapng (clientless attack)
- **Crack queue** — converts handshake/PMKID to hashcat `22000`, runs
  `hashcat -m 22000` against a wordlist, live progress + recovered key on the dashboard
- **Mock mode** — synthetic APs + a simulated crack so you can run the whole
  flow (scan → PMKID → crack → recovered key) with no hardware/root/GPU

## Requirements (live mode)

- Linux with `root`
- aircrack-ng suite: `sudo apt install aircrack-ng`
- for cracking: `sudo apt install hashcat hcxtools hcxdumptool`
- a wordlist, e.g. `rockyou.txt` (`/usr/share/wordlists/rockyou.txt` on Kali)
- a monitor-mode-capable adapter (e.g. Alfa AWUS036ACH)

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Run on Kali (full pipeline)

```bash
chmod +x run.sh
sudo ./run.sh          # venv + deps + tool check + launch
```
Open http://127.0.0.1:8000, then:

1. **mon mode** — enables monitor mode via airmon-ng (sets e.g. `wlan0mon`,
   switches the source to airodump-ng)
2. **Start** — live scan; your real APs + clients populate
3. **deauth** / reconnect a client → **check HS** to confirm a handshake
4. set your **wordlist**, **crack** → hashcat runs, key shows in CRACK JOBS

### Intel built-in cards (e.g. AX201)
Monitor mode + passive capture work; **packet injection does not**, so the
**deauth** and **PMKID** buttons won't do anything. For your own network,
just reconnect a device (toggle WiFi on your phone) to generate the
handshake, then **check HS**. For deauth/PMKID, use an injection-capable
USB adapter (Alfa AWUS036ACM / RTL8812AU / AR9271 / MT7612U).

## Run (mock — any OS, no root)

```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
Open http://127.0.0.1:8000, leave **mock** ticked, hit **Start**.

## Run (live capture)

```bash
sudo airmon-ng start wlan0        # creates wlan0mon
sudo $(which uvicorn) backend.main:app --host 127.0.0.1 --port 8000
```
Untick **mock**, set the interface to `wlan0mon`, hit **Start**.

## Layout

```
backend/
  main.py      FastAPI app, WebSocket hub, poll loop, routes
  scanner.py   airodump/aireplay/aircrack wrapper + CSV parser + mock
  cracker.py   PMKID capture, cap->22000 conversion, hashcat job queue + mock
frontend/
  index.html   single-file dashboard (vanilla JS + WebSocket)
```

## Cracking your own network

1. Scan, find your AP, hit **deauth** (forces a client to reconnect so you
   catch the WPA handshake) — or hit **PMKID capture** for a clientless grab.
2. Hit **check HS** to confirm a handshake landed.
3. Set your **wordlist** path, hit **crack** on the AP row. The job queues,
   hashcat runs mode 22000, and progress + the recovered key appear in the
   CRACK JOBS panel.

## Where to take it next

- WPS detection + Pixie-Dust (`reaver` / `bully`)
- PMKID capture (`hcxdumptool` / `hcxpcapngtool`)
- channel hopping / per-target lock
- queue cracking jobs to `hashcat` with status in the dashboard
- persist sessions + export results
