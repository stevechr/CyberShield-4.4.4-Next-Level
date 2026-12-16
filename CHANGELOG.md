## User administration: suspend, roles and cross-surface counts (2026-12-16)

- The admin panel can now **disable or enable** an account. Disabling revokes every session immediately and blocks password, login-link and Google sign-in; enabling restores access.
- Stored **roles** let an admin promote or demote another account from the panel. `ADMIN_EMAILS` still works as the bootstrap allowlist, and the last admin cannot be demoted or disabled.
- Admin accounts can no longer be deleted while they hold the admin role; demote first. Self-disable and self-demotion are refused.
- The snapshot now shows each account's role, disabled state and saved red-team run count (a count only, never the private run content), plus totals for disabled accounts and red-team runs.
- Deleting an account also deletes its saved red-team runs.
- Four new tests; full suite: 385 passed, 1 skipped.

## DOM XSS analysis, run trends and scheduled red-team runs (2026-12-16)

- The active web engine now statically traces inline JavaScript and event handlers from browser-controlled sources into DOM/code sinks (`innerHTML`, `eval`, `document.write`, jQuery HTML writes). Nothing is executed; sanitized flows are skipped and `postMessage` data is recognised as a source.
- Saved red-team history gains a trend view: `GET /api/redteam/history/trend` and a **Trend** button summarise risk, findings and paths per run with an improving/worsening/stable hint that says when runs are not comparable.
- The automation scheduler accepts `scope: "redteam"`: a scheduled run executes the Red Team Agent playbook with advanced scanning and keeps the findings, allowlist, owner token, pause/resume and alerts. The in-process scheduler stays disabled on Vercel, which is ephemeral.
- Ten DOM XSS tests, two trend tests and one scheduled red-team test; full suite run before release.

## Thorough scan mode (2026-12-16)

- New `Thorough mode` on the Red Team page: implies the advanced tier and widens every safe, read-only limit so a run can take its time.
- TCP inventory grows from 18 to the top 100 ports, scanned in parallel; the active web engine gets up to 600 requests on desktop (180 on the hosted web deployment), 20 pages, 8 parameters, 24 template probes and 200 discovery paths.
- Subdomain discovery rises to 300 candidates and 600 passive-source names with certificate transparency on; CVE lookups go from 1 product at CVSS 7.0 to 8 at 4.0 (3 at 6.0 on the web); AXFR asks every resolved nameserver and takeover checks rise to 50.
- Extra content-verified sensitive paths in thorough mode (git reflog, SVN, AWS credentials, package manifests, Dockerfile, compose file, Go debug vars, Apache server-info).
- The hosted web profile keeps a lower ceiling than the desktop app because the serverless function has a wall-clock limit. No intrusive behaviour is added.
- Coverage records the depth actually used, and a retest keeps it. Six new tests; full suite: 368 passed, 1 skipped.

## Red-team evidence completeness (2026-12-16)

- Every finding now lands somewhere in the report: ATT&CK-mapped or listed under `unmapped_findings` with its check id, evidence and fix.
- Techniques, attack paths and remediation items reference their supporting findings with the evidence excerpt.
- New coverage ledger per run: checks run and their types, failed checks with reasons, and an explicit not-tested list (client-side JavaScript, authenticated business logic, source/malware, credential attacks, plus the advanced-only checks on standard playbooks). A check that did not run is unknown, never clean.
- Four more tests; full suite: 332 passed, 1 skipped.

## AI red-team playbooks (2026-12-16)

- Five native playbooks inspired by public AI red-team projects: Red Team Agent, Pentest AI, Strix, Decepticon and RTG Red OS Arsenal. They are CyberShield profiles, not bundled third-party agent code.
- Each playbook sequences the existing read-only scanners (standard or advanced tier), maps evidence to MITRE ATT&CK with deterministic rules, and builds attack-path hypotheses that are explicitly unvalidated and list a safe next step.
- Optional stages: compliance context, remediation priorities and the bounded AI review. No stage executes exploits, brute-forces, persists, evades or exfiltrates.
- API: `GET /api/redteam/playbooks`, `POST /api/redteam/run`, with the same authorization, sign-in, rate-limit, scan-slot and allowance gates as a free scan.
- Frontend: `/redteam.html`, linked from the site navigation.
- Eleven new backend tests; full suite run before release.

## Release 4.10.0: proper desktop logo and a full menu bar (2026-12-14)

- Desktop 4.10.0 fixes the app logo in both apps (multi-size Windows icon, scaled fallback, real logo mark in the VA sidebar instead of "CS").
- The VA app gains File, Edit, View and Help menus: new session, open report, save JSON, ZIP bundle, preferences, exit, copy, paste, find, select all, theme toggle, full screen, shortcuts, documentation and about, with keyboard shortcuts.
- A Preferences dialog persists the theme, server URL and exit confirmation in the user profile.
- Release notes: `docs/RELEASE-NOTES-4.10.0.md`.

## Release 4.9.0: coverage ledger, report bundles and retest screen (2026-12-14)

- Desktop 4.9.0 ships the coverage ledger, the ZIP report bundle with a hashed manifest, the Retest & Verify Fixes screen and optional device-bound licensing. Release notes: `docs/RELEASE-NOTES-4.9.0.md`.
- The desktop source download now includes the `coverage` and `retest` modules it imports.

## Coverage ledger, report bundles and retest screen (2026-12-14)

- Coverage ledger (`backend/app/coverage.py`): groups the counters a scan already records into tested/untested asset rows (parameters, discovery paths, forms, subdomains, ports, source files, archive entries, nested archives) with a reason for every untested count, plus a headline "X of Y assets tested, Z not tested". Available as `POST /api/tools/coverage-ledger` with a Markdown render.
- Reports now show the ledger: the desktop HTML report gets a ledger panel, the PDF gets a coverage headline, and the JSON export carries `coverage_ledger`. Untested assets are labelled unknown, never clean.
- Report bundle (`save_report_bundle`): one ZIP with HTML, PDF, JSON and CSV reports, `evidence.json`, `coverage.md` and a `manifest.json` containing the SHA-256 of every member and a combined integrity hash. Source files can be included when the customer supplied them (bounded by size).
- Retest screen in the desktop app: load the earlier and re-scan JSON reports, see each finding as still reproducible, fixed or cannot confirm, override with a human verdict, and export the Markdown result.
- Seven new tests (coverage ledger, HTML ledger panel, bundle contents and manifest); full backend suite: 263 passed, 2 skipped.

## Device-bound desktop licenses (2026-12-14)

- New license service (`backend/app/licensing.py`): one-time keys with only hashes stored, seat limits, activation tokens bound to a device id, heartbeat, deactivation, and automatic reclaim of seats that have not checked in for 14 days.
- API under `/api/desktop/licenses`: issue (guarded by the automation token), activate, heartbeat, deactivate and status.
- Desktop client (`desktop/licensing.py`): device identity from a persisted install id plus machine GUID and system volume serial (stable across IP and MAC changes, different after a copy to another machine), Windows DPAPI-protected state, a 7-day offline grace period and https-only server URLs.
- Desktop app: Help > License activation dialog, live license banner, and an opt-in `CS_REQUIRE_LICENSE=1` switch that gates scans. Enforcement is off by default, so the existing free experience is unchanged.
- Six backend license tests and six desktop client tests; full suite: 246 passed, 2 skipped.

## Google sign-in for monitoring (2026-12-14)

- Optional "Continue with Google" on the monitoring page, using the OAuth 2.0 authorization-code flow with a state cookie. The callback exchanges the code, reads the verified Google email, links or creates the user by email, and opens the normal HttpOnly session.
- Only Google accounts with `email_verified` are accepted; the state value is compared in constant time and the token/userinfo calls are server-side. No Google password or token is stored.
- Configuration: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and the redirect URI `{FRONTEND_ORIGIN}/api/user-monitoring/auth/google/callback`. The button stays hidden when unconfigured.
- Four new tests with mocked Google endpoints (success, forged state, unverified email, missing configuration).

## Monitoring ownership verification and paid plans (2026-12-14)

- Domain ownership verification before any monitoring check runs: a DNS TXT record (`_cybershield-challenge.<host>` = `cybershield-verify=<token>`) or a six-digit code sent to an email address at the website's own domain. Existing monitors are grandfathered; unverified monitors are deferred, not probed.
- Incident-only notifications are now explicit and tested: checks run every 40 minutes by default, but email/Telegram is sent only when an incident opens (down, slowed, SSL expiry, content/DNS change, new scan findings, recovery). A repeated condition is not re-sent.
- Plan layer (`billing.py`, no SDK): Stripe Checkout session creation and a signed webhook (`t=<timestamp>,v1=<hmac>`, 5-minute tolerance) that stores plan state per user. Checks pause while a required plan is inactive and resume when the subscription is active.
- New API: `GET /billing`, `POST /billing/checkout`, `POST /billing/webhook`, and monitor verification endpoints (`/monitors/{id}/verify/dns`, `/verify/email`, `/verify/email/confirm`).
- Monitoring page: verification instructions and buttons per website, 40-minute default interval, plan pill and upgrade button.
- Six new tests (verification, incident-only email, webhook signature, plan gating); full backend suite: 233 passed, 2 skipped.

## Correlation, server hardening and report comparison (2026-12-14)

- Cross-engine finding correlation (`finding_correlation`): findings from different engines that describe the same issue at the same location are merged into one row with every source check id, the highest severity and the best confidence. Template and wordlist exposure matches share a family, and CVE findings merge by CVE id. The free-scan result now carries `finding_correlation` stats, and the benchmark reports how many duplicates were merged.
- Product-specific hardening hints (`server_hardening`): Apache, Nginx, IIS, PHP, Express and OpenSSH disclosures produce targeted configuration advice. Header values (and versions) are never echoed into the finding.
- Before/after report comparison (`report_compare`): two reports are matched by fingerprint into new, fixed, persisting and severity-changed findings, with a Markdown render. Available as `POST /api/tools/report-compare`.
- Benchmark: recall stays 11/11 with 0 false positives, and 14 findings are correlated to 12. Full suite: 227 passed, 2 skipped.

## Gap-closing slice: network, web, surface, intel, AI and compliance (2026-12-14)

- UDP discovery (`udp_discovery`): protocol probes for DNS, NTP, SNMP, SSDP, mDNS and TFTP. A reply proves an open service, silence is reported as open-or-filtered, and ICMP unreachable as closed. Wired into the advanced network audit, with findings for responding SNMP, SSDP and mDNS.
- Request-smuggling surface check: one request carrying conflicting `Content-Length` and `Transfer-Encoding`. No second request is ever appended, and a server that rejects the ambiguity is not flagged.
- File-upload audit: upload forms without an anti-CSRF token or submitted over plain HTTP (markup only, nothing is uploaded).
- Virtual-host discovery (`exposure`): bounded Host-header probes against the already validated target IP, comparing status, title, size and redirect.
- Origin-IP exposure: passive comparison of subdomain addresses against the CDN-fronted apex, reported only when a CDN/WAF is detected.
- Per-plugin CVE enrichment (`vulnintel.assess_components`): WordPress plugin/theme slugs and versions are matched to NVD CPEs (with a curated alias map), then enriched with EPSS and KEV; wired into the advanced CMS inventory.
- AI remediation evaluation (`ai_evaluation`): deterministic rubric (empty, too long, unsupported CVE, overclaim) applied to the orchestrator's prioritized actions. Unsupported CVE references are replaced and the evaluation summary is returned.
- Compliance mapping (`compliance`): findings mapped to PCI-DSS 4.0, OWASP ASVS 4.0, ISO 27001:2022, SOC 2 and NIST 800-53 controls; the free-scan API returns the summary and per-framework control counts.
- Benchmark: the fixture now contains an upload form and rejects ambiguous framing; recall is 11/11 with 0 false positives on clean endpoints. Full suite: 218 passed, 2 skipped.

## Competitive benchmark and analysis (2026-12-14)

- New `backend/benchmark` harness: a deliberately vulnerable in-process ASGI target with one planted weakness per class (XSS reflection, SQL error, open redirect, traversal, SSRF, XXE, exposed `.env`, exposed admin interface, secret in a response, CSRF-less form) plus clean control endpoints.
- The runner executes the real active and supplemental engines over HTTP, matches each signal by check id plus parameter or path, counts false positives only on endpoints with no planted weakness, and renders a Markdown report. Run it with `cd backend && python -m benchmark.run_benchmark`.
- The first run found two real defects, both fixed: a parameter named `url` was consumed by the redirect check so SSRF was never tested on it, and the fixture itself returned a SQL error for benign non-numeric input.
- Current result: 10/10 planted signals detected, 0 false positives on clean endpoints (44 requests over 10 pages). `backend/tests/test_benchmark.py` enforces both gates as a regression test.
- Added `docs/COMPETITIVE_ANALYSIS.md`: platform profiles, a capability matrix against Qualys, Tenable, Invicti, Acunetix, Burp Suite and Aikido, the implemented and gap lists, and the benchmark methodology. Competitor capabilities are documentation-level, not measured.
- New mixed-content check (`WEB-MIXED`): already-fetched HTTPS pages are inspected for `http://` subresources, with no extra requests.

## XXE and authenticated IDOR/BOLA checks (2026-12-14)

- The supplemental web engine now probes XML parameters for external entity processing: one control request and one entity pointing at a non-existent local file, judged only by new parser errors. Echoed input and rejected DOCTYPEs are ignored, and no real file is read.
- The authenticated page scan adds bounded access-control checks on object pages the account can already open: the same page requested without session cookies (missing authentication) and with a non-existent identifier (IDOR/BOLA candidate).
- No other user's identifier is requested, only GET is used, evidence is masked to `{id}` paths with status codes and lengths, and no response body is stored. Results carry an `authorization_checks` summary.
- Five new offline tests; full backend suite: 197 passed, 2 skipped.

## Engine registry, retries and pipeline (2026-12-14)

- New `engine_registry` plugin layer: every engine has one registered spec (name, category, description, retry budget), and new engines can be added without touching the scanner.
- `run` applies a shared retry policy for transient failures only (timeouts, network errors), never retries programming errors, and records attempts and duration.
- `run_pipeline` executes engines in order against one shared context, reports completed, failed, missing-implementation and unknown engines, and can stop or continue on error.
- Registers the real engines: surface, wordlist, active_web, webtests, cms, vulnintel, email, source_audit and malware.
- Existing job scheduling and the worker queue in the automation service are unchanged.

## Continuous asset-change monitoring (2026-12-14)

- New "Asset changes" monitor check: it snapshots public IPs, MX/NS records, subdomains (20-label DNS probe), common open ports and technology markers, then opens one incident per changed dimension (new subdomain, new open port, new IP, new technology).
- The first run stores the baseline only; incidents are deduplicated while one is open, and removed addresses or nameservers are reported as informational. Snapshots live in a dedicated table, so existing monitors keep working.
- The monitor form exposes the check with a note that it is heavier than uptime checks and suits a longer interval.

## CMS, plugin and dependency inventory (2026-12-14)

- New CMS engine fingerprints WordPress, Drupal, Joomla, Moodle, Laravel, Next.js and React, extracts WordPress plugin/theme slugs and versions from asset URLs, and parses exposed `package.json`, `composer.json` and `composer.lock` manifests into a dependency inventory.
- Real exposures are reported: anonymous WordPress user enumeration, enabled XML-RPC, publicly readable debug logs, readable version files and dependency manifests.
- Known dependency versions feed the vulnerability-intelligence engine, which now maps jQuery, lodash, Express, moment, axios, Bootstrap, React, Next.js, Vue, Laravel, Symfony, Monolog and PHPUnit to their NVD CPE names.
- Bounded to 10 HTTP requests in the desktop app and 5 in the hosted deep scan.

## Email and Exchange infrastructure (2026-12-14)

- New email engine probes Exchange front ends (`/owa`, `/ecp`, `/autodiscover`, `/mapi`, `/rpc`, `/powershell`) without authenticating, and flags internet-reachable ECP plus disclosed OWA versions.
- DNS posture now covers DKIM selector discovery (common selectors, estimated key size, revoked keys), MTA-STS, TLS-RPT, BIMI and autodiscover.
- SMTP inspection is read-only: greeting banner, EHLO capabilities, STARTTLS and negotiated TLS version. AUTH is never attempted, no mail transaction is sent, and open-relay testing is explicitly not performed.
- Desktop VA runs the full set including MX SMTP checks; the hosted deep scan runs DNS posture and bounded Exchange endpoint checks.

## Web and API depth checks (2026-12-14)

- New supplemental engine adds safe, non-destructive checks around the active assessment: open-redirect detection (marker URL, `Location` inspected and never followed), path-traversal candidates (non-existent marker file, judged only by error signatures), and SSRF surface (`.invalid` host, inferred only from server-side fetch errors).
- Also audits POST forms without anti-CSRF token fields, scans crawled responses for credential formats (AWS, Google, Slack, Stripe, GitHub, JWT, private keys) with every match masked, inventories enumerable IDs for manual IDOR/BOLA review without requesting other objects, and reports observed rate-limit headers.
- Every check shares the existing request budget, and findings state what was not done: no file read, no internal host contacted, no other user's object requested.

## Vulnerability intelligence (2026-12-14)

- New `vulnintel` engine extracts server, framework and CMS versions from HTTP banners and HTML generators, builds exact CPE names from a vendor alias map, and queries the NVD API 2.0 for matching CVEs.
- Every CVE is enriched with CVSS score and vector, EPSS probability and percentile, CISA KEV status and patch references, then reported as a medium-confidence finding with update guidance.
- Desktop VA checks up to 3 detected products and reports CVEs from CVSS 4.0; the hosted deep scan checks one product at CVSS 7.0 with short timeouts.
- Lookups are bounded, deduplicated by CVE, and fail soft: an offline or rate-limited API returns no CVEs instead of an error.
- Validated live against nginx 1.18.0: 6 CVEs matched and enriched, including KEV-listed CVE-2023-44487.

## External attack-surface discovery (2026-12-14)

- New `surface` engine: full DNS inventory (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, DMARC), resolving subdomain discovery from a bundled 150-label list, optional certificate-transparency names, and ASN/prefix/country ownership for each address.
- Desktop VA runs it on advanced profiles (with certificate transparency) and records subdomains, addresses, ASN and DNS record counts in the report plus the coverage summary.
- The hosted deep scan runs a bounded version (20 candidates, short DNS timeout, no CT lookup) so it stays inside the serverless time limit.
- Only DNS queries are made: discovered subdomains are listed, never connected to or probed.
- Lists live in `backend/app/wordlists/subdomains.txt` and can be extended like the path wordlist.

## Wordlist path discovery (2026-12-14)

- The active engine now probes a bundled wordlist of 300+ common paths, directories, backups, config files and admin surfaces during every scan.
- Hits are filtered with soft-404 detection, so a custom "not found" page that returns 200 no longer creates false positives.
- Discovered paths are classified by risk (sensitive file, backup, admin interface, docs) and merged into the normal findings and reports.
- Desktop VA and the hosted deep scan both enable discovery, bounded by the existing request budget.
- Operators can add their own lists in `backend/app/wordlists/` or point `CYBERSHIELD_WORDLIST_DIR` at another folder; no code change is needed.

## 4.8.0 - Exhaustive port sweep and visible coverage (2026-12-14)

- Desktop VA adds an Exhaustive profile that probes all 65,535 TCP ports with live progress.
- Network scan reports record ports probed, open ports, HTTP probes, pages crawled, parameters tested, active requests and elapsed time, shown in the app and in HTML/PDF exports.
- Known services keep their names during the full sweep, and the higher worker ceiling stays bounded by the memory budget.

## Free breach and password exposure checks (2026-12-14)

- Free Tools now includes an email breach check (XposedOrNot public breach index) that never stores or echoes the address.
- Added a password exposure check: the browser hashes locally and only the 5-character SHA-1 prefix reaches Have I Been Pwned's Pwned Passwords range API.
- Both endpoints are rate limited, bounded by timeouts and response caps, and covered by mocked tests.

## 4.7.0 - Verified in-app updates (2026-12-13)

- Desktop VA and Webroot Guard can check for, download, verify and install their own updates, at startup once a day or from the update button.
- Every update must match the SHA-256 hash published by the version endpoint; plain HTTP is refused except localhost.
- On Windows the guided setup performs the upgrade with a normal UAC prompt; portable and Linux builds replace themselves after exit.
- Declined versions are remembered, and the manual button still offers them.
- /api/desktop/version publishes the setup installer and Webroot Guard hashes, and source bundles include updater.py.

## In-app desktop updates (2026-12-13)

- Desktop VA and Webroot Guard check for updates at startup once a day and from their update buttons, with a remembered skip for declined versions.
- Updates stream with progress, are verified against the published SHA-256 hash, and install through the Windows setup or the platform binary.
- The default update server is now https://cybersoftshield.com instead of localhost.
- /api/desktop/version now publishes the setup installer and Webroot Guard hashes.

## Stronger desktop engines (2026-12-13)

- Desktop VA port inventory expanded from 20 to 87 ports, with 30 risky-port classifications and 12 banner-grabbing services.
- Subnet discovery now probes 15 common ports per host instead of 6.
- Local worker ceilings raised for the dedicated PC (port scan 16, subnet 24), still bounded by available memory.
- Added SameSite cookie checking, credentialed-CORS detection, and more validated exposed-path checks (.git/config, .DS_Store, WordPress user enumeration, actuator/health).
- Source/ZIP audit flags hidden executables and Office macro parts by name only, without extraction or execution.
- Build scripts now bundle the genuine report emblem.

## Engine refinement, report branding (2026-12-13)

- Reports now render the genuine shield emblem and wordmark instead of a tiny, squashed full-logo image; the PDF header mark was redrawn to match.
- Web baseline: added HSTS max-age, permissive CSP and cookie-protective-flag checks from headers already fetched (no new requests, no raw values in evidence).
- Deep VA: added SPF include-chain, DMARC pct and CAA issue-directive correlation from DNS records already fetched.
- Desktop VA: added Permissions-Policy wildcard, COOP/CORP and weak-cipher checks from data already collected.
- Local agent: added a filename-only webshell-name indicator (no content read, no execution).
- All checks stay read-only, bounded and within the existing 6-8 GB RAM worker budget.

﻿## 4.4.4-next-level - Reliability and polish

- Fixed desktop webroot guard false positive on Windows: normal NTFS files reported as world-writable (\ o666\), which incorrectly blocked baseline creation. POSIX world-writable check is now skipped on Windows.
- Validated built-in test suite: 77 passed, 2 skipped, 0 failed.
- Kept 4.4.4 branded VAPT report exports (PDF/HTML/CSV/JSON, 3 variants) and hardened free tools.
## 4.4.1-free â€” Production hardening

- Added fail-closed production settings validation for exact host allowlists and HTTPS frontend origins.
- Enforced a minimum 32-character automation owner token when configured in production, and required an explicit automation domain allowlist.
- Changed trusted proxy count default to zero; proxy trust must be configured deliberately.
- Added a monitoring database readiness check and container health check.
- Made the frontend container wait for API health before startup.
- Added regression tests for production configuration and readiness failures.

# Cybersoft Shield (free edition)

A free website security scanner, a set of free security tools, and a free desktop vulnerability scanner.
**No customer accounts, no admin identities, no prices, no license keys.** Public one-off scans remain stateless. Optional recurring monitoring stores only configured jobs and scan run records in a local SQLite database protected by a separate owner token.

## What is in it

| Part | What it does |
|---|---|
| `frontend/` | Static website: home, free scan, scan scopes (Baseline / Deep / Full), free tools, desktop download, about and legal pages |
| `backend/` | FastAPI app: public scanner/tools/AI/desktop endpoints plus optional owner-token protected `/api/automation/*` scheduled monitoring |
| `desktop/shield_va_desktop.py` | Desktop VA application: web/LAN/subnet scans, ZIP/source audits, scheduled scans, HTML/JSON/CSV/PDF reports. |
| `desktop/shield_guard_desktop.py` | Webroot Guard GUI: local suspicious-code scans, trusted SHA-256 baselines, change comparison and continuous monitoring. |
| `desktop/agent/cybersoft_shield_agent.py` | Local-only webroot agent: suspicious code/webshell indicators, upload-folder executable checks, secrets/backups, SHA-256 baselines and continuous local integrity monitoring. |

## Run locally

```bash
cp .env.example .env
docker compose up --build        # site on http://localhost:3000
# optional ClamAV signatures for the file scanner:
docker compose --profile malware up --build
```

Without Docker:

```bash
cd backend && pip install -r requirements.txt && uvicorn app.main:app --port 8000
# serve ./frontend with any static server and proxy /api to :8000 (see frontend/nginx.conf)
```

Tests: `cd backend && pytest -q`

Vercel: `vercel.json` serves `frontend/` and runs the API from `api/index.py`. Rate limits are in memory per
instance there, so they are only approximate on serverless.

## Scan scopes (all free)

- **Baseline**: IP/CMS detection, TLS certificate, security headers, HTTPS redirect
- **Deep**: plus cookie/CORS, SPF/DMARC/CAA, HTTP methods, sensitive paths, HTML checks
- **Full**: plus TLS protocol/cipher audit and a bounded TCP port/banner inventory

The caller must tick "I am authorised". Private and loopback addresses are blocked. Deep and Full touch the
target much harder, so they have their own per-IP limit (`HEAVY_SCAN_PER_HOUR`) and a concurrency cap.
Because the Full scope probes ports on third-party hosts from your server's IP, consider disabling it
(remove `"full"` from `SCOPES` in `backend/app/free_scan_api.py`) if you expose the site publicly.

## Desktop app downloads

CyberShield provides two separate desktop applications:

- **Cybersoft Shield Desktop VA** â€” web/LAN/subnet and source/ZIP assessment, scheduled local scans and report export.
- **Cybersoft Shield Webroot Guard** â€” local webroot security scan, trusted SHA-256 baselines, file-change comparison and continuous monitoring.

The `Build Cybersoft Shield Desktop Apps` GitHub Actions workflow builds standalone Windows executables, Linux executables and macOS `.app` bundles (ZIP archives). It builds both applications on each operating system, generates SHA-256 manifests, uploads CI artifacts, and attaches assets to GitHub Releases when a `v*` tag is pushed. Run it manually from Actions for test builds. Native binaries are not checked into the source tree; the API serves prebuilt assets from `desktop/dist/` when an operator places them there, otherwise it serves a clearly labelled source fallback package.

macOS artifacts are not code-signed or notarized in this free pipeline. Windows executables are not Authenticode-signed. Production distribution should add publisher signing/notarization and publish verified release assets before directing end users to install them.

For local development, Python 3.12+ and Tk support are required. Webroot Guard stores baselines, reports and monitor events under `~/.cybersoft-shield/`, outside the selected webroot by default. It never executes scanned files or changes scanned content.

## Configuration

See `.env.example`. Set `ALLOWED_HOSTS` to your exact real hostname(s). `TRUSTED_PROXY_COUNT` defaults to `0` (no proxy headers trusted); set it to the exact number of trusted proxies only when the final trusted proxy overwrites `X-Forwarded-For`. The included Docker nginx does this, so use `1` for that topology. Production startup rejects wildcard hosts and non-HTTPS frontend origins.


## Local webroot agent

Download the agent from `/api/desktop/agent`. It requires Python 3.9+ and runs on the server or workstation that can read the website document root. Example:

```bash
python cybersoft_shield_agent.py scan --root /var/www/html --output ~/shield-report.json
python cybersoft_shield_agent.py baseline --root /var/www/html --baseline ~/.cybersoft-shield/site.json
python cybersoft_shield_agent.py monitor --root /var/www/html --baseline ~/.cybersoft-shield/site.json --interval 300
```

The agent is local-only, makes no network requests, executes no scanned files, and does not modify the webroot. It excludes VCS metadata, dependency, virtual-environment and cache directories from deep scanning and reports them as coverage gaps. Baselines and reports must be outside the webroot. Baseline creation is blocked when critical/high findings or scan-coverage gaps exist unless `--force` is deliberately used after manual review. Monitoring appends local JSONL events and does not send cloud/email notifications. Keep the monitor process running with an operating-system service manager for persistent operation.

## File scanning confidence

The online file scanner combines static indicators with ClamAV when the daemon is reachable. A `Clean` verdict is returned only when ClamAV reports a clean signature scan and no static risk threshold is met. If ClamAV is unavailable, a file with no detected indicators is reported as `Inconclusive`; heuristic checks cannot prove a file is safe. The risk score is an indicator score, not a malware probability. Uploads are not retained by the application, but the multipart framework and hosting platform may temporarily buffer uploads.

## Security boundaries

- The public website scanner accepts public hostnames only and blocks DNS answers that are not globally routable. It pins its scan connection to a validated resolved IP.
- Public scans require an explicit authorization confirmation. Deep/full scans are rate-limited and concurrency-limited.
- The desktop scanner intentionally supports local/LAN targets because it runs on the operator's workstation. Use it only on assets you own or are authorized to assess.
- This project does not create customer accounts, administrator accounts, an admin dashboard, or billing. Public one-off scans remain stateless; scheduled monitoring persists only owner-configured jobs and run records when enabled.
- The product is an assessment aid, not a guarantee that a website or file is free of vulnerabilities or malware.

## AI-assisted defensive assessment (optional)

CyberShield provides deterministic evidence analysis plus an optional multi-agent LLM review. The AI roles include security triage, false-positive validation and remediation planning. Confirmed findings always originate from scanner evidence; model output is advisory and cannot execute tools or modify targets.

Provider modules use an OpenAI-compatible chat-completions interface. Supported IDs: `ollama`, `lm_studio`, `llama_cpp`, `vllm`, `localai`, `gemini`, `groq`, `openrouter`, `openai`, and `custom`. Local providers incur no per-request API fee but require local hardware/model downloads. Gemini, Groq and OpenRouter may offer free quotas or free model routes, but availability, eligibility, rate limits and terms change. OpenAI API usage is paid. No provider is required: deterministic analysis works without any LLM.

Configure the backend environment using `.env.example`: `CYBERSHIELD_AI_PROVIDER`, `CYBERSHIELD_AI_BASE_URL` (optional override), `CYBERSHIELD_AI_MODEL`, `CYBERSHIELD_AI_API_KEY` (hosted providers only), `CYBERSHIELD_AI_TIMEOUT`, and `CYBERSHIELD_AI_AGENT_MODE=multi|single`. Local model requests run serially to reduce RAM/VRAM pressure; hosted multi-agent calls can run up to three specialist requests concurrently. Never put provider credentials in frontend code or commit them. A cloud-hosted backend cannot reach a user's laptop at `127.0.0.1`; local inference requires the backend to run on the same machine/network as the model server.

Endpoints: `GET /api/ai/status`, `GET /api/ai/providers`, and `POST /api/ai/assessment`. Assessment requires `confirmed_authorised=true` and accepts `baseline`, `deep`, or `full`. No user accounts, admin accounts or billing are added. The one-off AI endpoint is stateless; scheduled monitoring stores its own run history only when enabled.

See [docs/AI-ARCHITECTURE.md](docs/AI-ARCHITECTURE.md) for provider setup, orchestration, privacy and safety details.


## Automated website monitoring (optional)

CyberShield can run recurring, persistent monitoring without customer or admin accounts. The scheduler runs inside the API process, stores job definitions and scan history in SQLite, uses the existing safe scanner plus optional AI evidence analysis, and can email alerts when a scan detects newly observed high/critical findings. It does not exploit, change, patch, or delete anything on a target.

Automation is deliberately **off by default**. Before enabling it, configure these server-side variables in `.env`:

```dotenv
CYBERSHIELD_AUTOMATION_TOKEN=use-a-long-random-secret-at-least-32-characters
CYBERSHIELD_AUTOMATION_ALLOWED_DOMAINS=example.com,staging.example.com
CYBERSHIELD_AUTOMATION_DB=/data/cybershield-automation.sqlite3
# Optional SMTP alerts
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_FROM=cybershield@example.com
ALERT_EMAIL=security-owner@example.com
SMTP_USER=
SMTP_PASSWORD=
SMTP_STARTTLS=true
```

Only exact configured domains and their subdomains are accepted. Public IPs, localhost, private targets, unlisted domains, and URL credentials remain blocked by the scanner's target validation. Scheduling is limited to 6-168 hours and 25 active jobs. Baseline and Deep scopes are supported; Full port inventory is intentionally excluded from unattended scheduling. The Docker Compose setup mounts a persistent volume at `/data`. Back up this volume.

Create a recurring monitor (the owner token is sent as a header, never in a URL):

```bash
curl -X POST http://localhost:3000/api/automation/jobs \
  -H 'Content-Type: application/json' \
  -H 'X-Cybershield-Token: YOUR_OWNER_TOKEN' \
  -d '{"hostname":"www.example.com","scope":"baseline","interval_hours":24,"confirmed_authorised":true,"run_now":true}'
```

Manage it with `GET /api/automation/jobs`, `POST /api/automation/jobs/{id}/pause`, `POST /api/automation/jobs/{id}/resume`, `POST /api/automation/jobs/{id}/run`, `GET /api/automation/jobs/{id}/runs`, and `GET /api/automation/jobs/{id}/runs/{run_id}`. Every management endpoint requires the owner token. `GET /api/automation/status` exposes only whether the feature is configured, not the protected asset list.

For reliable continuous operation, deploy with Docker Compose or another always-on process manager. A serverless deployment that scales to zero or starts multiple independent instances is not a reliable scheduler: run one dedicated always-on worker/API instance and share its persistent database. Configure HTTPS and rotate the owner token if it is exposed.


## 4.4.1 production-hardening patch

- Production configuration now fails closed for wildcard/empty host allowlists and non-HTTPS frontend origins.
- Automation owner tokens configured in production must be at least 32 characters; automation cannot be enabled without an explicit domain allowlist.
- Trusted proxy count now defaults to zero to prevent accidental trust of spoofable forwarding headers.
- Readiness checks verify the configured monitoring database can be queried; Docker waits for API readiness before starting nginx.
- The API container includes a health check.

The patch does not add customer identity, billing, distributed job queues, or horizontal-scaling support. Scheduled monitoring remains intended for one always-on API/worker instance with persistent storage.

## 4.4.2 â€” Monitoring expansion
- Added independently scheduled 1â€“60 minute uptime checks, latency, TLS expiry, DNS change and incident tracking.
- Added owner-token monitoring console and uptime/incident APIs.
- No user accounts, admin identities, subscriptions or billing added.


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

