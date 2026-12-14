# CyberSoft Shield Desktop Applications - 4.10.0

This release contains two desktop security tools with improved policy checks, more precise exposure validation, higher-confidence local secret detection, and memory-aware scan concurrency.

**Recommended system:** Windows 10/11 (64-bit), at least 8 GB RAM (16 GB is comfortable for subnet sweeps), about 1 GB of free disk for the apps and reports, and no GPU. More CPU cores make port and subnet scans faster, since those run in parallel.

The desktop apps run on your own PC, so they scan a much wider surface than the shared web service: an 87-port inventory with service banners, 30 risky-port classifications, 15-port subnet discovery, and in-memory archive inspection for hidden executables and Office macros. The scan engines adapt their network worker counts to available system memory. On 6–8 GB PCs they use a bounded worker pool scaled to your machine, and reduce concurrency when other apps leave little memory available. Subnet discovery generates only the first 256 host addresses lazily, so a large CIDR range does not allocate millions of addresses at once.

## Included applications

### Desktop VA (`shield_va_desktop.py`)
- Authorized web, LAN and subnet vulnerability assessment.
- Basic, Advanced and Deep source/ZIP security audit workflows.
- TLS, HTTP security, host/service and exposed-path checks.
- HSTS and Content Security Policy quality checks, with stronger verification for exposed files.
- Local scheduled scans and report export to PDF, HTML, CSV and JSON.
- Report dropdown: each format offers Scan Only, With Recommendations and Without Recommendations.
- HTML and PDF reports use the CyberSoft Shield logo, navy/blue styling and severity colour coding.

### Webroot Guard (`shield_guard_desktop.py`)
- Local webroot and application-directory inspection.
- Suspicious PHP/JavaScript, webshell, exposed-secret and upload-folder indicators.
- Credential-context and entropy checks for hard-coded secrets; secret values are never copied into findings.
- SHA-256 trusted baselines, file-change comparison and continuous local monitoring.
- Reports, baselines and event logs are stored outside the selected webroot under `~/.cybersoft-shield/`.

## Install

Python 3.12+ and Tk support are recommended. The desktop apps have no third-party runtime dependencies.

**Windows:** run `CybersoftShield-Setup.exe`, read and accept the terms, continue through the setup pages, then select **Install**. The wizard installs both apps, adds Start Menu shortcuts, and can add optional desktop shortcuts. The standalone `CybersoftShieldVA-windows.exe` and `CybersoftShieldGuard-windows.exe` are also available for portable use.

**macOS:** a native macOS application bundle is not currently provided. The published desktop downloads are for Windows and Linux.

**Linux:** extract `CybersoftShield-Linux.tar.gz`, then launch `CybersoftShieldVA` or `CybersoftShieldGuard` from a terminal. If needed, make the file executable with `chmod +x`.

The installer terms are in [`EULA.txt`](EULA.txt). Check the release's platform-specific SHA-256 manifest before running a downloaded file.

## Updates

Both desktop apps check for a newer build shortly after launch, at most once a day, and ask before downloading anything. The same check is available from the update button (Desktop VA sidebar, Webroot Guard title bar, or Help menu). A check that fails while offline stays silent; a manual check explains the error.

- The update server is `https://cybersoftshield.com` and can be overridden with `CS_SHIELD_URL` (plain HTTP is accepted only for localhost).
- Downloads are streamed with progress and checked against the SHA-256 hash published by `/api/desktop/version` before they run.
- On Windows the guided setup installer performs the update, so Windows may ask for administrator approval when the app is installed under Program Files. The installer reopens the app when it finishes.
- Portable builds replace their own executable after exit; a build installed in a protected folder should use the setup instead.
- A declined version is remembered and is not offered again automatically; the update button still offers it.

**Publishing an update (maintainers):** bump `APP_VERSION` in both desktop apps and `AppVersion` in `installer.iss`, rebuild with `build-desktop.ps1`, refresh the SHA-256 manifests, publish the new release assets (the download endpoints use `releases/latest`), and deploy the backend so `/api/desktop/version` reports the same version.


## Run from source

Python 3.12+ and Tk support are required. The desktop apps have no third-party runtime dependencies. Use the launch scripts:

**Windows:** `launch-va-windows.bat` or `launch-guard-windows.bat`.

**Linux (or macOS from source):**

```bash
chmod +x launch-va-unix.sh launch-guard-unix.sh
./launch-va-unix.sh
./launch-guard-unix.sh
```

## Build native downloadable apps

The project includes native build scripts:

- Windows: `desktop/build-desktop.ps1` (run in PowerShell; creates two `.exe` files).
- Linux: `desktop/build-desktop.sh` (creates two standalone Linux executables).
- Windows and Linux release builds: `.github/workflows/build-desktop.yml` (GitHub Actions).

The native build process needs internet access once to install PyInstaller. Windows setup additionally uses Inno Setup. Build each OS on that OS; do not copy an executable from another OS. The GitHub Actions workflow builds Windows and Linux packages and publishes release downloads with checksum manifests when a version tag is pushed.

## Safety

Only scan systems and directories you own or have explicit permission to assess. The Webroot Guard engine is local-only: it does not execute scanned files, make network requests, quarantine files or modify the selected webroot. Findings are indicators for human review, not proof of compromise or proof of cleanliness. Review the installer terms before installing.

## Integrity

Verify the adjacent `SHA256SUMS.txt` manifest before running downloaded binaries. Current free Windows builds are not code-signed; Windows SmartScreen may show an unknown-publisher warning.
