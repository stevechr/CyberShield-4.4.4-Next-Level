# Cybersoft Shield 4.5.0

## Scan engine improvements

- Deep web scans assess HSTS duration and key Content Security Policy directives, in addition to checking whether the headers exist.
- Wildcard CORS is reported as informational. A wildcard alone does not prove that private information can be read, and browsers reject credentialed wildcard responses.
- Common exposure checks now validate recognizable file formats or content patterns. Generic application fallback pages are less likely to appear as exposed `.env`, backup ZIP, `.DS_Store`, or actuator health files.
- Desktop VA applies the same policy-quality checks and tighter content validation to its advanced web checks.
- Webroot Guard checks credential-shaped assignments for high entropy without copying secret values into findings, and reports skipped coverage.

## Scope and limitations

All network checks are bounded configuration and exposure probes. They do not exploit vulnerabilities, authenticate into services, upload data, or modify targets. Port checks and deeper scans should only run on systems the operator owns or has explicit permission to assess. Findings remain indicators for human review, not proof of exploitability or compromise.

Windows standalone desktop applications are built from the same source as this release. Linux native binaries must be built on Linux; the Windows build cannot validate or replace them.
