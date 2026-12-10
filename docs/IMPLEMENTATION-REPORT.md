# CyberShield 4.4.1-free — implementation report

## 4.4.1 hardening changes

- Production configuration rejects wildcard or empty host allowlists and requires an HTTPS frontend origin.
- Configured automation tokens must be at least 32 characters in production; an explicit allowed-domain list is mandatory.
- Trusted proxy count defaults to zero. Operators must explicitly configure the number of trusted proxies and ensure the final proxy overwrites forwarding headers.
- `/health/ready` now checks monitoring database access when scheduled monitoring is enabled and returns HTTP 503 on failure.
- Docker API health checks were added, and nginx waits for API health.
- Added regression coverage for production configuration and database readiness failure.

## Verification

- Backend test suite: **62 passed**.
- Python compilation and archive integrity checks: see release verification notes.
- Docker image build, live deployment, dependency audit, native desktop signing, and external penetration testing have not been performed in this environment.

## Existing 4.4.0 product scope retained

The free edition remains account-less and does not include customer accounts, role-based administration, subscriptions, billing, tenant isolation, distributed queues, or a horizontally scalable monitoring worker. Scheduled monitoring is intended for one always-on instance with persistent storage. Do not expose owner-token automation endpoints without HTTPS and a strong secret.
