# Cybersoft Shield 4.4.4 (free edition)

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
docker compose up --build        # site on http://localhost:3000; ClamAV starts by default
```

Without Docker:

```bash
cd backend && pip install -r requirements.txt && uvicorn app.main:app --port 8000
# serve ./frontend with any static server and proxy /api to :8000 (see frontend/nginx.conf)
```

Tests: `cd backend && pytest -q`

Vercel: `vercel.json` serves `frontend/` and runs the API from `api/index.py`. Rate limits are in memory per
instance there, so they are only approximate on serverless.



## Free diagnostics tools

The Free Tools page (`/tools.html`) includes:
- URL structure, phishing-indicator and TLS/DNS checks.
- Redirect destination tracing (HEAD-only, max 8 hops, public destinations only).
- File indicator scan with ClamAV signature scan when the daemon is available; otherwise verdict remains `inconclusive` unless a known static malicious indicator is detected.
- Public IP metadata and reverse DNS (not geolocation/ASN ownership).
- DNS A, AAAA, MX, NS, TXT, CAA and CNAME lookup.
- Host availability and TLS certificate expiry inspection, including expiry data for untrusted certificates.
- SPF/DMARC checks, plus local-only password-strength and JWT inspection.

The remote tools reject private/internal destinations. Redirect tracing validates every hop and only permits standard HTTP/HTTPS ports. It does not download page bodies or execute content.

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

- **Cybersoft Shield Desktop VA** — web/LAN/subnet and source/ZIP assessment, scheduled local scans and report export.
- **Cybersoft Shield Webroot Guard** — local webroot security scan, trusted SHA-256 baselines, file-change comparison and continuous monitoring.

The `Build Cybersoft Shield Desktop Apps` GitHub Actions workflow builds both applications as standalone Windows executables, Linux executables and macOS `.app` bundles (ZIP archives). It generates SHA-256 manifests, uploads CI artifacts, and attaches assets to GitHub Releases when a `v*` tag is pushed. Run it manually from Actions for test builds. The source archive includes Windows and Linux local build scripts. Native binaries are not checked into this source archive; build them on their target OS or download the matching CI/release artifact.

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

## Continuous monitoring (owner-operated; no user/admin/billing system)

The monitoring console is available at `/monitor.html`. It uses the deployment owner token (`CYBERSHIELD_AUTOMATION_TOKEN`) rather than customer accounts. The token is held only in page memory and sent in the `X-Cybersoft-Token` header; reload or close the page to clear it. Use HTTPS and keep the token private.

Monitoring includes independent 1–60 minute HTTP(S) availability and response-latency checks, TLS certificate expiry visibility, public DNS change detection, incident open/resolve transitions, retained uptime history, and separately scheduled 6–168 hour baseline/deep security assessments. The API exposes `/api/automation/jobs`, `/api/automation/incidents`, and per-job `/uptime` and `/incidents` endpoints. Targets must be explicitly authorised and within `CYBERSHIELD_AUTOMATION_ALLOWED_DOMAINS`; only public DNS results are accepted. Checks do not exploit or remediate targets.

**Deployment requirement:** run the API scheduler on a persistent Docker host/VM with the named `shield_automation` volume. Do not rely on Vercel serverless functions or ephemeral filesystem storage for recurring monitoring. Set a unique random owner token of at least 32 characters, a narrow domain allowlist, and SMTP settings if email notifications are required.


## Additional free diagnostics (4.4.2 maintenance update)

The Free Tools page now includes public IP information, DNS record lookup, and HTTP/HTTPS host availability checks. API routes:

- `POST /api/tools/ip-info` — public IP metadata and reverse DNS.
- `POST /api/tools/dns-check` — A, AAAA, MX, NS, TXT, CAA, and CNAME.
- `POST /api/tools/host-check` — public DNS validation, HTTP/HTTPS response, latency, and TLS days remaining.

The offline Desktop ZIP/source audit now offers **Basic**, **Advanced**, and **Deep** profiles. It scans archive members without extracting or executing them. Existing file malware scanning remains available at `POST /api/tools/file-scan`.

All remote diagnostics are bounded and reject non-public targets. Use only assets you own or are authorised to assess. See `docs/VAPT-IMPLEMENTATION-AND-SCAN-REPORT.md` for the tested scope and limitations.
