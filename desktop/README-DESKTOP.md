# CyberSoft Shield Desktop Application - 4.14.3

This release contains one desktop security tool with improved policy checks, more precise exposure validation, higher-confidence local secret detection, and memory-aware scan concurrency.

**Recommended system:** Windows 10/11 (64-bit), at least 8 GB RAM (16 GB is comfortable for subnet sweeps), about 1 GB of free disk for the apps and reports, and no GPU. More CPU cores make port and subnet scans faster, since those run in parallel.

The desktop app runs on your own PC, so it scans a much wider surface than the shared web service: an 87-port inventory with service banners, 30 risky-port classifications, 15-port subnet discovery, and in-memory archive inspection for hidden executables and Office macros. The scan engines adapt their network worker counts to available system memory. On 6–8 GB PCs they use a bounded worker pool scaled to your machine, and reduce concurrency when other apps leave little memory available. Subnet discovery generates only the first 256 host addresses lazily, so a large CIDR range does not allocate millions of addresses at once.

## Included application

### Desktop VA (`shield_va_desktop.py`)
- Authorized web, LAN and subnet vulnerability assessment.
- Basic scans run right away. Standard, Advanced and Deep scans (web and source/ZIP) are locked and handed out on request: the app asks for your email and sends the request to the CyberSoft Shield team.
- TLS, HTTP security, host/service and exposed-path checks.
- HSTS and Content Security Policy quality checks, with stronger verification for exposed files.
- Local scheduled scans and report export to PDF, HTML, CSV and JSON.
- Report dropdown: each format offers Scan Only, With Recommendations and Without Recommendations.
- HTML and PDF reports use the CyberSoft Shield logo, navy/blue styling and severity colour coding.

## Install

Python 3.12+ and Tk support are recommended. The desktop app has no third-party runtime dependencies.

**Windows:** run `CybersoftShield-Setup.exe`, read and accept the terms, continue through the setup pages, then select **Install**. The wizard installs the app, adds Start Menu shortcuts, and can add an optional desktop shortcut.

**macOS:** a native macOS application bundle is not currently provided. The published desktop downloads are for Windows and Linux.

**Linux:** extract `CybersoftShield-Linux.tar.gz`, then launch `CybersoftShieldVA` from a terminal. If needed, make the file executable with `chmod +x`.

The installer terms are in [`EULA.txt`](EULA.txt). Check the release's platform-specific SHA-256 manifest before running a downloaded file.

## Updates

The desktop app checks for a newer build shortly after launch, at most once a day, and asks before downloading anything. The same check is available from the update button in the sidebar or the Help menu. A check that fails while offline stays silent; a manual check explains the error.

- The update server is `https://cybersoftshield.com` and can be overridden with `CS_SHIELD_URL` (plain HTTP is accepted only for localhost).
- Downloads are streamed with progress and checked against the SHA-256 hash published by `/api/desktop/version` before they run.
- On Windows the guided setup installer performs the update, so Windows may ask for administrator approval when the app is installed under Program Files. The installer reopens the app when it finishes.
- Portable builds replace their own executable after exit; a build installed in a protected folder should use the setup instead.
- A declined version is remembered and is not offered again automatically; the update button still offers it.

**Publishing an update (maintainers):** bump `APP_VERSION` in the desktop app and `VERSION` at the repository root, rebuild with `build-desktop.ps1`, refresh the SHA-256 manifests, publish the new release assets (the download endpoints use `releases/latest`), and deploy the backend so `/api/desktop/version` reports the same version.


## Run from source

Python 3.12+ and Tk support are required. The desktop app has no third-party runtime dependencies. Use the launch scripts:

**Windows:** `launch-va-windows.bat`.

**Linux (or macOS from source):**

```bash
chmod +x launch-va-unix.sh
./launch-va-unix.sh
```

## Build native downloadable apps

The project includes native build scripts:

- Windows: `desktop/build-desktop.ps1` (run in PowerShell; creates one `.exe`).
- Linux: `desktop/build-desktop.sh` (creates one standalone Linux executable).
- Windows and Linux release builds: `.github/workflows/build-desktop.yml` (GitHub Actions).

The native build process needs internet access once to install PyInstaller. Windows setup additionally uses Inno Setup. Build each OS on that OS; do not copy an executable from another OS. The GitHub Actions workflow builds Windows and Linux packages and publishes release downloads with checksum manifests when a version tag is pushed.

## Safety

Only scan systems you own or have explicit permission to assess. The scan engine does not execute scanned files, quarantine files or modify the scanned content. Findings are indicators for human review, not proof of compromise or proof of cleanliness. Review the installer terms before installing.

## Integrity

Verify the adjacent `SHA256SUMS.txt` manifest before running downloaded binaries. Current free Windows builds are not code-signed; Windows SmartScreen may show an unknown-publisher warning.
