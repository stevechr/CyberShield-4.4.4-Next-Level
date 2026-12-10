# Continuous monitoring operations

## Architecture

CyberShield uses two independent schedules per monitored hostname:

- **Availability schedule:** lightweight HTTPS/HTTP HEAD probes, configurable from 1 to 60 minutes.
- **Security assessment schedule:** baseline or deep assessment, configurable from 6 to 168 hours.

The monitoring worker records response status, latency, TLS days remaining (when a verified TLS handshake is possible), and a fingerprint of the validated public DNS addresses. It opens incidents on outage transitions, resolves availability incidents after recovery, records DNS changes, and tracks TLS expiry warnings. The most recent 500 uptime checks are retained per asset; the most recent 100 full assessment runs are retained per asset.

## Required deployment

Run the API as a persistent container or VM. Do not deploy the scheduler on Vercel serverless functions or rely on ephemeral local storage.

1. Copy `.env.example` to `.env`.
2. Generate a unique owner token: `openssl rand -hex 32`.
3. Set `CYBERSHIELD_AUTOMATION_TOKEN` to that value.
4. Set `CYBERSHIELD_AUTOMATION_ALLOWED_DOMAINS` to the smallest comma-separated set of domains you own or are explicitly authorised to monitor. Avoid broad parent domains unless every subdomain is in scope.
5. Keep `CYBERSHIELD_AUTOMATION_DB=/data/cybershield-automation.sqlite3`.
6. Configure SMTP host, port, sender, recipient, and credentials if email incident notifications are required.
7. Start with `docker compose up -d --build` and verify `/health/ready`.
8. Open `/monitor.html` over HTTPS, enter the owner token, and add an authorised hostname.

Docker Compose persists `/data` in the `shield_automation` named volume. Back up this volume regularly. Restrict access to the monitoring console at the reverse proxy/network layer as an additional control.

## API

All job, uptime-history, run-history and incident endpoints require `X-Cybersoft-Token`.

- `GET /api/automation/status`
- `POST /api/automation/jobs`
- `GET /api/automation/jobs`
- `GET /api/automation/incidents`
- `GET /api/automation/jobs/{job_id}/uptime`
- `GET /api/automation/jobs/{job_id}/incidents`
- `POST /api/automation/jobs/{job_id}/run`
- `POST /api/automation/jobs/{job_id}/pause`
- `POST /api/automation/jobs/{job_id}/resume`

## Operational boundaries

- Only allowlisted hostnames are accepted. Hostnames must resolve exclusively to globally routable IP addresses before probes run.
- Connections are pinned to a validated public IP for the probe; private, loopback, link-local and other non-global targets are rejected.
- Checks are non-exploitative. No brute force, credential testing, intrusive crawling, destructive tests, or automatic remediation is performed.
- Uptime checks are best-effort. The worker polls its due queue every 15 seconds; the configured 1-minute cadence is not a guaranteed SLA or external multi-region monitoring service.
- A single API worker and SQLite database are intended for a small owner-operated deployment. For larger fleets or high availability, move scheduling to a durable queue/worker architecture and use a managed database with locking and migrations.
- Keep the owner token secret. The console does not persist it in browser storage; it remains in page memory until reload/close. Always use HTTPS.
