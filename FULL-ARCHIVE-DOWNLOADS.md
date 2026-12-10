# Full CyberSoft Shield 4.4.4 archive

This archive contains the full application source, frontend, backend, hardened Free Tools APIs, desktop applications, report generators, generated VAPT report variants, build scripts, release workflow and documentation.

## Free Tools
- URL reputation/phishing indicators.
- Redirect destination trace with public-address checks and a bounded HEAD-only chain.
- File malware indicator scan with ClamAV signature integration.
- Public IP/reverse-DNS information.
- DNS A/AAAA/MX/NS/TXT/CAA/CNAME lookup.
- Host availability and TLS expiry checks.
- SPF/DMARC checks, local password-strength and JWT inspection.

## Desktop apps
- `desktop/shield_va_desktop.py` — Desktop VA 4.4.4.
- `desktop/shield_guard_desktop.py` — Webroot Guard.
- `desktop/agent/` — local webroot agent.
- `desktop/downloads/CyberSoftShield-Desktop-Apps-4.4.4-source.zip` — combined desktop source package.
- `desktop/downloads/CyberSoftShieldVA-4.4.4-<platform>.zip` and `CyberSoftShieldGuard-4.4.4-<platform>.zip` — portable per-platform source packages.
- `desktop/build-desktop.ps1`, `desktop/build-desktop.sh`, and `.github/workflows/build-desktop.yml` — native build process.

## VAPT reports
- `docs/VAPT-REPORT-4.4.4.md` — scope, static scan results, validation and limitations.
- `reports/VAPT-4.4.4/` — Basic, Advanced and Deep reports in PDF, HTML, CSV and JSON; each has Scan Only, With Recommendations and Without Recommendations variants.

## Important packaging note
The included per-platform desktop ZIPs are portable Python source packages with OS-specific launchers, not compiled native installers. Native `.exe`, Linux frozen binaries and macOS `.app` bundles must be built on their respective operating systems using the included build scripts/workflow. This environment did not have PyInstaller installed and did not produce signed native installers.

The online file scanner returns a signature-based Clean verdict only when ClamAV returns a clean result. Docker Compose starts ClamAV by default; first startup can take time to download signatures. Serverless deployments without a reachable ClamAV daemon remain heuristic-only and report inconclusive when no known indicator is found.
