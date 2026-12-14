#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python -m pip install --upgrade pyinstaller
mkdir -p desktop/dist
pyinstaller --noconfirm --clean --onefile --windowed --name CybersoftShieldVA \
  --paths backend \
  --add-data "backend/app/wordlists:app/wordlists" \
  --add-data "desktop/assets/cyber-soft-shield-logo.png:assets" --add-data "desktop/assets/cybersoft-shield-emblem.png:assets" desktop/shield_va_desktop.py
pyinstaller --noconfirm --clean --onefile --windowed --name CybersoftShieldGuard \
  --paths desktop --collect-submodules agent \
  --add-data "desktop/assets/cyber-soft-shield-logo.png:assets" desktop/shield_guard_desktop.py
cp dist/CybersoftShieldVA desktop/dist/CybersoftShieldVA-linux
cp dist/CybersoftShieldGuard desktop/dist/CybersoftShieldGuard-linux
chmod 755 desktop/dist/CybersoftShieldVA-linux desktop/dist/CybersoftShieldGuard-linux
(cd desktop/dist && sha256sum CybersoftShieldVA-linux CybersoftShieldGuard-linux > SHA256SUMS-linux.txt)
echo "Linux desktop apps created in desktop/dist"
