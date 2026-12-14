$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
python -m pip install --upgrade pyinstaller
New-Item -ItemType Directory -Force desktop/dist | Out-Null
pyinstaller --noconfirm --clean --onefile --windowed --name CybersoftShieldVA `
  --paths backend `
  --icon desktop/assets/cybersoft-shield.ico `
  --add-data "backend/app/wordlists;app/wordlists" `
  --add-data "desktop/assets/cyber-soft-shield-logo.png;assets" --add-data "desktop/assets/cybersoft-shield-emblem.png;assets" desktop/shield_va_desktop.py
pyinstaller --noconfirm --clean --onefile --windowed --name CybersoftShieldGuard `
  --icon desktop/assets/cybersoft-shield.ico --paths desktop --collect-submodules agent `
  --add-data "desktop/assets/cyber-soft-shield-logo.png;assets" --add-data "desktop/assets/cybersoft-shield-emblem.png;assets" desktop/shield_guard_desktop.py
Copy-Item dist/CybersoftShieldVA.exe desktop/dist/CybersoftShieldVA-windows.exe -Force
Copy-Item dist/CybersoftShieldGuard.exe desktop/dist/CybersoftShieldGuard-windows.exe -Force
$iscc = @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($iscc) {
  $version = (Get-Content VERSION -Raw).Trim()
  & $iscc "/DAppVersion=$version" desktop/installer.iss
  if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed with exit code $LASTEXITCODE" }
} else {
  Write-Warning 'Inno Setup is not installed; the standalone .exe files were built, but the guided setup installer was skipped.'
}
Get-FileHash desktop/dist/CybersoftShieldVA-windows.exe -Algorithm SHA256
Get-FileHash desktop/dist/CybersoftShieldGuard-windows.exe -Algorithm SHA256
if (Test-Path desktop/dist/CybersoftShield-Setup.exe) { Get-FileHash desktop/dist/CybersoftShield-Setup.exe -Algorithm SHA256 }
Write-Host 'Windows desktop apps created in desktop/dist'
