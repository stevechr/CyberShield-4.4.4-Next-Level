# CyberSoft Shield 4.4.4 — Source VAPT & Release Validation Report

**Assessment date:** 10 December 2026  
**Target:** CyberShield 4.4.4 source tree  
**Assessment type:** Offline static source/ZIP audit, backend regression tests, Python syntax compilation, and Free Tools JavaScript syntax validation.  
**Scope limitation:** This is not a live production penetration test, a dependency/SCA certification, or a guarantee that the application is vulnerability-free.

## 1. Release changes assessed

- Hardened URL checks to reject private, loopback, link-local and reserved IP literal destinations.
- Added redirect destination tracing using bounded HEAD requests, validating every hop against public DNS/IP policy.
- Added TLS certificate inspection that reports certificate trust and expiry separately.
- Updated host availability checks to preserve expiry evidence for certificates that fail trust validation.
- Updated DNS record lookup so MX/TXT/CAA/NS/CNAME records can be queried without requiring an A/AAAA web endpoint.
- Added Free Tools page controls for redirect tracing and certificate expiry.
- Enabled ClamAV service by default in Docker Compose. The first startup requires signature database initialisation; deployments without ClamAV remain heuristic-only and must not claim a clean scan.
- Updated Desktop VA version to 4.4.4 and retained branded PDF/HTML/CSV/JSON report export in three styles.

## 2. Static source scan results

The supplied source tree was scanned without executing source files or extracting archive content.

| Profile | Files scanned | Pattern findings | High | Medium | Low | Info |
|---|---:|---:|---:|---:|---:|---:|
| Basic | 59 | 4 | 4 | 0 | 0 | 0 |
| Advanced | 59 | 64 | 9 | 55 | 0 | 0 |
| Deep | 59 | 65 | 9 | 56 | 0 | 0 |

### Triage notes

- The scanner reported matches in automated test fixtures containing intentionally fake credentials and deliberately dangerous example code. These are test payloads, not evidence of production secrets or execution paths.
- Static rules also matched the scanner's own malware-indicator string literals (for example, strings containing `eval(...)`) and frontend DOM rendering patterns. Such matches require contextual manual review.
- Severity labels are rule classifications, not CVSS-confirmed exploitability or a probability of compromise.
- No finding should be marked confirmed without reviewing its file, data flow, reachability, and runtime context.

## 3. Functional validation

**Backend automated tests:** 79 passed, 0 failed.

Validated areas include:
- Public URL and file scanning.
- DNS, host and IP tools.
- SPF/DMARC checks.
- Malware indicator handling and ClamAV result semantics.
- Redirect tracing limits and private-destination rejection.
- TLS certificate expiry reporting when certificate trust validation fails.
- Desktop downloads, update metadata, and automation safeguards.
- Rate limiting and authorization controls.

**Python syntax compilation:** passed for project Python modules.

**Free Tools JavaScript syntax:** passed with Node.js syntax validation.

**PDF pagination regression:** passed; long reports preserve tail findings across pages.

## 4. Free tools behaviour and boundaries

- URL checker analyses URL structure and public DNS/TLS signals. It is an indicator-based assessment, not a third-party reputation-feed verdict.
- Redirect tracing follows at most eight HEAD redirects, uses standard HTTP/HTTPS ports only, and rejects non-public destination addresses. Some servers do not support HEAD; such traces may be partial.
- File scanning uses ClamAV signatures when the daemon is reachable, plus static heuristics. A heuristic-only result without a signature verdict remains `inconclusive` unless a known malicious indicator is detected.
- IP Info returns globally routable address properties and reverse DNS only. It does not claim authoritative geolocation, ISP, ASN or ownership.
- DNS lookup queries A, AAAA, MX, NS, TXT, CAA and CNAME records.
- Host and certificate tools report HTTP(S) reachability, latency, certificate trust and expiry separately.

## 5. Desktop distribution status

- Desktop VA and Webroot Guard source apps, launchers, icons, build scripts and the multi-platform GitHub Actions workflow are included.
- Portable `.bat`, `.sh`, and `.command` launchers require Python and Tk on the target computer.
- Native Windows `.exe`, Linux frozen binaries and macOS `.app` bundles must be built on their target OS or by the included CI workflow. No native installer was built in this Linux environment because PyInstaller/native signing tools were unavailable.
- Native binaries are not signed/notarized in this free build pipeline.

## 6. Deployment checklist

1. Start with `docker compose up --build`; ClamAV now starts by default and needs time to initialise virus definitions.
2. Confirm ClamAV is reachable before treating a file scan as signature-scanned.
3. Keep persistent storage for ClamAV signatures and monitoring database.
4. Configure the monitoring owner token and exact allowed-domain list before enabling recurring monitoring.
5. Deploy behind HTTPS with the documented host/proxy configuration.
6. Run authorised end-to-end checks after deployment, including a harmless EICAR test file in a controlled environment.

## 7. Overall conclusion

The 4.4.4 Free Tools additions and fixes pass the backend regression suite. The static source audit produced pattern matches requiring manual triage; they are not confirmed vulnerabilities. ClamAV runtime availability and native desktop installers remain deployment/build-dependent and were not claimed as live-verified in this environment.
