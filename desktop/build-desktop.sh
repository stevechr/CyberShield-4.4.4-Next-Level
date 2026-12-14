#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python -m pip install --upgrade pyinstaller
mkdir -p desktop/dist
pyinstaller --noconfirm --clean --onefile --windowed --name CybersoftShieldVA \
  --paths backend \
  --add-data "backend/app/wordlists:app/wordlists" \
  --add-data "desktop/assets/cyber-soft-shield-logo.png:assets" --add-data "desktop/assets/cybersoft-shield-emblem.png:assets" desktop/shield_va_desktop.py
cp dist/CybersoftShieldVA desktop/dist/CybersoftShieldVA-linux
chmod 755 desktop/dist/CybersoftShieldVA-linux
(cd desktop/dist && sha256sum CybersoftShieldVA-linux > SHA256SUMS-linux.txt)
echo "Linux desktop app created in desktop/dist"
