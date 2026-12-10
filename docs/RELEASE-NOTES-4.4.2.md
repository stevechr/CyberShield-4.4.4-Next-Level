# CyberShield 4.4.2 — Monitoring Expansion

## Added
- Owner-token monitoring console at `/monitor.html`; no customer accounts, admin users, subscriptions or billing.
- Independent HTTP(S) uptime checks configurable from 1 to 60 minutes, with response code and latency.
- TLS certificate remaining-days tracking when a verified HTTPS connection is available.
- Public DNS change detection using fingerprints of validated public A/AAAA results.
- Incident timeline with outage open/recovery resolution and TLS-expiry warnings.
- Bounded per-asset uptime history retention (latest 500 checks).
- API endpoints for uptime history and incident lists.
- Security assessments remain independently scheduled every 6–168 hours.
- Deployment guidance for persistent scheduler + durable SQLite volume.

## Safety boundaries
- Owner token required for all monitoring job and history endpoints.
- Target must be explicitly authorised and within configured domain allowlist.
- DNS must resolve only to globally routable addresses; connections pin to a validated address.
- No exploit checks, brute force, intrusive crawling, or automatic remediation.
- Recurring scheduler is disabled on Vercel; deploy on a persistent container/VM.

## Limitations
- Scheduler cadence is best-effort polling, not a high-availability SLA.
- A single worker is intended for a small owner-operated deployment; use an external durable queue/worker architecture before scaling.
- TLS remaining-days data is unavailable if HTTPS certificate verification fails; the security assessment reports certificate validation findings separately.
