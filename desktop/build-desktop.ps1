$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
python -m pip install --upgrade pyinstaller
New-Item -ItemType Directory -Force desktop/dist | Out-Null
pyinstaller --noconfirm --clean --onefile --windowed --name CybersoftShieldVA `
  --icon desktop/assets/cybersoft-shield.ico `
  --add-data "desktop/assets/cyber-soft-shield-logo.png;assets" desktop/shield_va_desktop.py
pyinstaller --noconfirm --clean --onefile --windowed --name CybersoftShieldGuard `
  --icon desktop/assets/cybersoft-shield.ico --paths desktop --collect-submodules agent `
  --add-data "desktop/assets/cyber-soft-shield-logo.png;assets" desktop/shield_guard_desktop.py
Copy-Item dist/CybersoftShieldVA.exe desktop/dist/CybersoftShieldVA-windows.exe -Force
Copy-Item dist/CybersoftShieldGuard.exe desktop/dist/CybersoftShieldGuard-windows.exe -Force
Get-FileHash desktop/dist/CybersoftShieldVA-windows.exe -Algorithm SHA256
Get-FileHash desktop/dist/CybersoftShieldGuard-windows.exe -Algorithm SHA256
Write-Host 'Windows desktop apps created in desktop/dist'
