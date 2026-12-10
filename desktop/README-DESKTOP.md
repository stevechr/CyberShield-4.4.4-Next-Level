# CyberSoft Shield Desktop Applications — 4.4.4

This release contains two desktop security tools with branded application icons and the 4.4.4 VAPT report export system.

## Included applications

### Desktop VA (`shield_va_desktop.py`)
- Authorized web, LAN and subnet vulnerability assessment.
- Basic, Advanced and Deep source/ZIP security audit workflows.
- TLS, HTTP security, host/service and exposed-path checks.
- Local scheduled scans and report export to PDF, HTML, CSV and JSON.
- Report dropdown: each format offers Scan Only, With Recommendations and Without Recommendations.
- HTML and PDF reports use the CyberSoft Shield logo, navy/blue styling and severity colour coding.

### Webroot Guard (`shield_guard_desktop.py`)
- Local webroot and application-directory inspection.
- Suspicious PHP/JavaScript, webshell, exposed-secret and upload-folder indicators.
- SHA-256 trusted baselines, file-change comparison and continuous local monitoring.
- Reports, baselines and event logs are stored outside the selected webroot under `~/.cybersoft-shield/`.

## Download / run from source

Python 3.12+ and Tk support are recommended. The desktop apps have no third-party runtime dependencies.

**Windows:** install Python from python.org with Tcl/Tk enabled, then run `launch-va-windows.bat` or `launch-guard-windows.bat`.

**macOS / Linux:** ensure Python 3 and Tk are installed, then run:

```bash
chmod +x launch-va-unix.sh launch-guard-unix.sh
./launch-va-unix.sh
./launch-guard-unix.sh
```

## Build native downloadable apps

The full project includes native build scripts:

- Windows: `desktop/build-desktop.ps1` (run in PowerShell; creates two `.exe` files).
- Linux: `desktop/build-desktop.sh` (creates two standalone Linux executables).
- Windows, Linux and macOS release builds: `.github/workflows/build-desktop.yml` (GitHub Actions).

The native build process needs internet access once to install PyInstaller. Build each OS on that OS; do not copy an executable from another OS. Windows and macOS binaries are not bundled into this source ZIP because this package was assembled on Linux and cross-OS executables cannot be safely produced here. The GitHub Actions workflow builds the three native platforms and uploads checksum manifests. Tag a release `v4.4.4` or later to publish release assets.

## Safety

Only scan systems and directories you own or have explicit permission to assess. The Webroot Guard engine is local-only: it does not execute scanned files, make network requests, quarantine files or modify the selected webroot. Findings are indicators for human review, not proof of compromise or proof of cleanliness.

## Integrity

Verify the adjacent `SHA256SUMS.txt` manifest before running downloaded binaries. Current free builds are not code-signed/notarized; Windows SmartScreen or macOS Gatekeeper may show an unidentified-publisher warning.
