# CyberShield 4.4.1-free

This patch hardens the existing 4.4.0-free codebase. It does not claim to turn the free edition into a multi-tenant commercial SaaS.

## Changes

- Fail-closed production settings validation: exact host allowlist and HTTPS origin required.
- Automation owner token must be at least 32 characters when enabled in production; an explicit allowed-domain list is required.
- Trusted proxy count defaults to zero. Configure proxy trust only for a known reverse-proxy chain.
- Readiness checks verify persistent monitoring database access.
- Docker API health check and nginx health dependency.
- Regression tests for these controls.

## Production environment checklist

1. Set `APP_ENV=production`.
2. Set `ALLOWED_HOSTS` to exact deployed hostnames, comma-separated.
3. Set `FRONTEND_ORIGIN` to the HTTPS origin (scheme + hostname only).
4. Set `TRUSTED_PROXY_COUNT` to the actual trusted proxy count; the included nginx topology uses `1`.
5. If enabling automation, create a unique random token of at least 32 characters and restrict the allowlist to assets you own.
6. Mount persistent storage for `/data`; run a single scheduler instance.
7. Put the service behind HTTPS and keep SMTP/AI credentials server-side.
8. Run CI, dependency audit, backup/restore checks, and an independent security assessment before launch.

## Known limitations

- No customer login, tenant isolation, admin dashboard, subscription billing, or usage metering.
- SQLite + in-process scheduler is not a horizontally scalable job system.
- Per-process rate limiting is not a substitute for distributed edge/API rate limiting.
- Native desktop binaries are not signed by this patch.
- No live deployment or external penetration test is included.
