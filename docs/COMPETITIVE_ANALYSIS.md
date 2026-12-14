# Competitive analysis and gap plan

Status: living document, last reviewed 2026-12-14.

Scope: Qualys, Tenable, Invicti (Acunetix), Burp Suite, Aikido and other
platforms that overlap with Cybersoft Shield: web application scanning,
external attack-surface discovery, vulnerability intelligence and continuous
monitoring.

How to read this: vendor capabilities are summarized from public product
documentation and are subject to edition, module and licensing differences.
No competitor product was run in this environment, so nothing here is a
measured comparison. Measured evidence exists only for Cybersoft Shield, in
[`backend/benchmark`](../backend/benchmark) (see "Reproducible evidence").

## 1. Platform profiles

### Qualys

- **Strengths:** very broad agentless coverage from a single cloud platform
  (VMDR, Web Application Scanning, Policy Compliance, ASM, FIM). Strong asset
  inventory, patch correlation and enterprise reporting. Large knowledge base
  and mature false-positive tuning.
- **Limitations:** cloud-only SaaS, scanned through a vendor appliance or
  cloud scanner; heavy module-based licensing. Web scanning depth is good but
  not manual-tester grade. Extending detection logic yourself is not possible.
- **Architecture:** central cloud backend plus scanner appliances/agents;
  signatures and knowledge base are vendor-controlled and closed.

### Tenable

- **Strengths:** Nessus is the de-facto reference for network vulnerability
  scanning, with plugin breadth unmatched for infrastructure and compliance.
  Tenable One adds attack-surface management, web application scanning and
  exposure analytics. Strong CVE/plugin mapping.
- **Limitations:** network-first design; web/API testing is a smaller part of
  the portfolio. Plugin-based and license-heavy. Closed plugin ecosystem.
- **Architecture:** plugin engine (NASL) with a cloud analytics layer;
  extensible only by writing NASL plugins inside the vendor model.

### Invicti / Acunetix

- **Strengths:** strong authenticated black-box web scanning, proof-based
  scanning (it tries to prove exploitability rather than just flag), good
  JavaScript-heavy SPA support, API discovery, issue trackers and compliance
  reports. Acunetix is the mid-market product in the same family.
- **Limitations:** commercial closed scanners; daemon/agent deployment;
  configuration is complex; false positives still require triage; no local
  free tier.
- **Architecture:** crawling engine plus attack modules and a proof engine;
  vendor-defined modules, no user plugin path for new checks.

### Burp Suite

- **Strengths:** the reference manual testing tool. Burp Pro has a scanner,
  API testing, extensive extensions (BApp store), excellent interception and
  session handling. Burp Enterprise scales it with scheduling, CI integration
  and reporting.
- **Limitations:** manual-first; automation requires the commercial scanner;
  attack-surface discovery and continuous monitoring are limited or separate;
  no vulnerability-intelligence enrichment comparable to Qualys/Tenable.
- **Architecture:** Java proxy with an extension API - highly extensible, but
  the user must build or buy extensions for anything beyond the core.

### Aikido

- **Strengths:** application security posture management across SAST, DAST,
  SCA, secrets, containers and cloud posture; developer-first workflow with
  pull-request gating and auto-fix suggestions. Fast onboarding, modern UI.
- **Limitations:** younger platform, less network/external-surface depth than
  Qualys/Tenable; DAST is one part of a broad but shallower suite; SaaS-only.
- **Architecture:** SaaS aggregation of multiple analyzers; strong developer
  integration, limited custom engine work.

### Others worth tracking

Detectify (deep external surface + DAST), Intruder (managed continuous
scanning), Snyk (developer SCA/SAST), Rapid7 InsightVM/AppSpider, Checkmarx,
SonarQube and OWASP ZAP (the open-source DAST baseline). ZAP is the closest
open reference for engine architecture; Snyk is the closest for dependency
intelligence.

## 2. Capability matrix

✓ means a documented primary capability, — means absent or only incidental.
The notes column records nuance (partial, edition-specific, or unverified).

| Capability | Qualys | Tenable | Invicti | Acunetix | Burp Suite | Aikido | Shield | Notes |
|---|---|---|---|---|---|---|---|---|
| Continuous external attack-surface discovery | ✓ | ✓ | — | — | — | — | ✓ | Shield: DNS, subdomains, ASN, change monitoring |
| Network port and service scanning | ✓ | ✓ | — | — | — | — | ✓ | Shield: common + exhaustive 65,535-port sweep |
| Unauthenticated web DAST | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | |
| Authenticated web scanning | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Shield: one same-host login form and one page, plus bounded access-control checks |
| API security testing | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Shield: OpenAPI import, GraphQL introspection, CORS |
| CMS and dependency auditing | — | — | ✓ | ✓ | ✓ | ✓ | ✓ | Shield: CMS fingerprint, plugins, manifests |
| Vulnerability intelligence (CVSS/EPSS/KEV) | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | Shield: NVD + EPSS + KEV |
| Email and Exchange infrastructure checks | — | ✓ | — | — | — | — | ✓ | |
| Web malware / webshell detection | — | ✓ | ✓ | ✓ | — | ✓ | ✓ | Shield: ClamAV adapter + source indicators; hosted file scan |
| Defacement / content-change monitoring | ✓ | ✓ | ✓ | — | — | ✓ | ✓ | Shield: content hash monitor check |
| Asset-change and new-subdomain alerts | ✓ | ✓ | ✓ | — | — | ✓ | ✓ | |
| AI-assisted triage and remediation | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Shield: optional provider-backed orchestrator |
| HTML/PDF/CSV/JSON evidence reports | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | |
| Free self-hosted desktop app, unlimited local scans | — | — | — | — | — | — | ✓ | |
| User-extensible engines / wordlists | — | — | — | — | ✓ | — | ✓ | Shield: engine registry, plugin path, wordlists |
| Built-in reproducible benchmark | — | — | — | — | — | — | ✓ | `backend/benchmark` |

Shield-only rows are product-position rows, not quality claims. Every ✓ row is
a capability claim, not a parity claim: depth per capability differs, and only
Shield has been measured here.

## 3. Where Shield stands

### Genuinely implemented (evidence in repo)

- External surface: DNS inventory, subdomain list probing, ASN/ownership,
  hosting/CDN/WAF fingerprinting, asset-change monitoring.
- Network: TCP port and service detection, banners, exhaustive profile,
  admin-interface exposure, live progress and coverage metrics.
- Web/API: crawl, wordlist discovery with soft-404 filtering, template checks,
  reflected/SQL-error differentials, open redirect, traversal, SSRF surface,
  XXE, CSRF audit, secret scanning, rate-limit headers, OpenAPI import,
  GraphQL introspection, CORS.
- Auth: same-host login form scanning, signed-out access check and bounded
  IDOR/BOLA probes (never another user's identifier).
- Email/Exchange: OWA/ECP/autodiscover/MAPI exposure, DKIM/MTA-STS/TLS-RPT/
  BIMI, read-only SMTP inspection.
- CMS/dependencies: WordPress/Drupal/Joomla/Moodle/Laravel/Next.js/React
  fingerprinting, plugin/theme inventory, manifest parsing, CVE mapping.
- Intelligence: CPE matching against NVD, CVSS, EPSS, KEV.
- Monitoring: uptime, SSL expiry, content change, DNS change, scheduled scan,
  response time, asset change, incidents and alerts.
- Reporting and platform: HTML/PDF/CSV/JSON, risk scoring, desktop app,
  updater, engine registry with retries and a pipeline runner.

### Gaps versus the leaders

1. **Distributed scan workers and job queue** - Shield runs bounded local
   work; Qualys/Tenable/Invicti scale horizontally.
2. **UDP service discovery** - TCP only today.
3. **HTTP request smuggling, file upload, mixed content, virtual-host
   discovery, origin-IP exposure** - listed in scope, not implemented.
4. **CMS plugin/theme vulnerability depth** - versions are inventoried, but
   per-plugin CVE lookup depends on the dependency feed.
5. **Authenticated IDOR/BOLA depth** - bounded by design; multi-user
   comparison with owned accounts would need a session-aware design.
6. **AI remediation quality** - the orchestrator exists; prompts and output
   schemas can be tightened with evaluation.
7. **Compliance frameworks** (PCI-DSS, SOC2, ISO 27001 mapping) - leaders have
   formal compliance reporting.
8. **Manual-testing depth** - Burp remains the reference for hands-on work.
9. **Enterprise SSO/RBAC/multitenancy** - deliberately out of scope in this
   phase per the project requirements.

### Strengths that are real today

- Runs locally, free and unlimited, on the user's own machine.
- Open, modular engines and wordlists that the user can extend.
- Evidence-first findings with explicit non-destructive limits, masked
  secrets and no fabricated results.
- A built-in benchmark that scores the real engines against ground truth.

## 4. Reproducible evidence

`backend/benchmark` starts a deliberately vulnerable ASGI target in-process
and runs the real active and supplemental engines against it over HTTP:

```
cd backend
python -m benchmark.run_benchmark
```

The runner matches each planted signal by check id plus parameter or path,
counts false positives only on endpoints with no planted weakness, and lists
every other finding for review. The current run detects 10/10 planted signals
with 0 false positives on clean endpoints (44 requests, 10 pages). CI-style
regression: `backend/tests/test_benchmark.py`.

Honesty note: this measures Shield against a known target. It does not
measure Shield against Qualys, Tenable, Invicti, Burp or Aikido, because those
products are not licensed or installed here. A vendor comparison would need
their scanners run against the same target, which can only be done with the
user's licenses.

## 5. Next slices, in priority order

Implemented since the last review: UDP discovery, request-smuggling surface
check, file-upload audit, mixed-content detection, virtual-host discovery,
origin-IP exposure, per-plugin CVE enrichment, AI remediation evaluation and
compliance mapping (see CHANGELOG).

Remaining:

1. Distributed scan workers and a persistent job queue.
2. Manual-testing depth (Burp remains the reference).
3. Enterprise SSO/RBAC/multitenancy, deliberately out of scope in this phase.
