# CyberSoft Shield 4.4.4 â€” Free Tools Reliability Update

## Free tools
- Hardened URL checks to reject private, loopback, link-local and reserved IP literal destinations.
- Improved URL shortener recognition for subdomains of known shortener domains.
- Added safe redirect tracing (`POST /api/tools/redirect-check`) using bounded HEAD requests, a maximum of eight hops, DNS/IP public-address validation at every hop, standard HTTP(S) ports only, and no response-body downloads.
- Added a dedicated TLS certificate inspection endpoint (`POST /api/tools/certificate-check`) that reports expiry separately from certificate trust validation.
- Improved host availability checks so expiry information can still be collected when TLS trust verification fails.
- DNS record lookups no longer require the domain to have a public A/AAAA web endpoint before querying MX/TXT/CAA/NS/CNAME records.
- Added corresponding Free Tools page controls for redirect tracing and TLS expiry.

## Malware scanning
- ClamAV is started by default in the Docker Compose deployment rather than requiring an optional profile. First startup can take time while signature databases initialise.
- The API continues to report `inconclusive` when no signature verdict is available; heuristic-only scans are never represented as a confirmed clean verdict.
- Deployments without a reachable ClamAV daemon (for example serverless hosting) retain heuristic-only coverage and should show that limitation.

## Desktop and reporting
- Updated Desktop VA version to 4.4.4.
- Retained the branded PDF/HTML reports and three report styles across PDF, HTML, CSV and JSON.
- Refreshed full source desktop bundle and report examples for this release.

## Validation
- Windows webroot-guard false-positive fix applied (POSIX world-writable check skipped on Windows; 77 passed, 2 skipped, 0 failed).
- Backend regression suite: 79 passed.
- Python compilation: passed.
- PDF pagination regression test: passed.
- Free Tools JavaScript syntax: validated separately.
- Source tree static audit: 59 files; 65 pattern findings (9 high, 56 medium). These are automated matches, not confirmed vulnerabilities. Test fixtures intentionally include dummy secrets and dangerous sample code; scanner rule literals and dynamic HTML rendering patterns also contribute to false positives.
- No live production deployment, external DNS/HTTP check, or ClamAV signature verdict was performed in this environment.

## Known limitations
- IP Info reports public-IP properties and reverse DNS only; it does not include authoritative geo/ASN/ISP data.
- Redirect tracing uses HEAD. Some sites reject HEAD or behave differently for GET, so a partial trace is possible.
- ClamAV requires internet access on first startup to retrieve signatures and persistent storage for its database.
- Native desktop binaries must be built on each target OS or published by the included GitHub Actions workflow. This environment did not contain PyInstaller and cannot produce signed native installers.

