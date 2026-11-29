#!/usr/bin/env bash
# One-command launcher for Kali / Linux.
#   sudo ./run.sh
# Root is required for monitor mode, capture, deauth and airmon-ng.
set -e
cd "$(dirname "$0")"

if [ "$EUID" -ne 0 ]; then
  echo "!! Run with sudo:  sudo ./run.sh"
  echo "   (monitor mode + capture need root)"
  exit 1
fi

# venv + deps
if [ ! -d .venv ]; then
  echo "[*] creating virtualenv..."
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
echo "[*] installing python deps..."
pip install -q -r requirements.txt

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
exec uvicorn backend.main:app --host 127.0.0.1 --port 8000
