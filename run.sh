#!/usr/bin/env bash
# One-command launcher for Kali / Parrot / Debian-based Linux.
#   sudo ./run.sh
# Root is required for monitor mode, capture, deauth and airmon-ng.
set -e
cd "$(dirname "$0")"

if [ "$EUID" -ne 0 ]; then
  echo "!! Run with sudo:  sudo ./run.sh"
  echo "   (monitor mode + capture need root)"
  exit 1
fi

# venv if available, else fall back to system packages (fine on a live pentest OS)
USE_VENV=1
# Treat a venv as valid only if its activate script exists; a partial/broken
# .venv (e.g. left by a failed run without python3-venv) is cleaned up.
if [ ! -f .venv/bin/activate ]; then
  rm -rf .venv
  echo "[*] creating virtualenv..."
  if ! python3 -m venv .venv 2>/dev/null || [ ! -f .venv/bin/activate ]; then
    echo "[!] python3-venv unavailable — using system packages instead"
    echo "    (tip: sudo apt install -y python3-venv  for an isolated env)"
    rm -rf .venv
    USE_VENV=0
  fi
fi

echo "[*] installing python deps..."
# Only add --break-system-packages on newer pip that enforces PEP 668;
# older pip doesn't know the flag (and doesn't need it).
BSP=""
if python3 -m pip install --help 2>/dev/null | grep -q -- --break-system-packages; then
  BSP="--break-system-packages"
fi
if [ "$USE_VENV" -eq 1 ]; then
  # shellcheck disable=SC1091
  source .venv/bin/activate
  pip install -q -r requirements.txt
  UVICORN=(uvicorn)
else
  python3 -m pip install -q $BSP -r requirements.txt
  UVICORN=(python3 -m uvicorn)
fi

# tool check
echo "[*] checking wireless tools:"
missing=0
for t in iw airmon-ng airodump-ng aireplay-ng aircrack-ng hashcat hcxdumptool hcxpcapngtool; do
  if command -v "$t" >/dev/null 2>&1; then
    printf "    \033[32mok\033[0m    %s\n" "$t"
  else
    printf "    \033[31mMISS\033[0m  %s\n" "$t"
    missing=1
  fi
done
if [ "$missing" -eq 1 ]; then
  echo "    -> install with: sudo apt install aircrack-ng hashcat hcxtools hcxdumptool"
fi

echo "[*] starting dashboard on http://127.0.0.1:8000"
exec "${UVICORN[@]}" backend.main:app --host 127.0.0.1 --port 8000
