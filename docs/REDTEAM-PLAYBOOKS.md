# Red-team playbooks

CyberShield ships five native red-team playbooks. They are profiles inspired by
public AI red-team projects, not bundled copies of their code, and they never
run exploit code.

| Playbook | ID | Depth | Focus | Stages |
|---|---|---|---|---|
| Red Team Agent | `red_team_agent` | Advanced | Full-spectrum | ATT&CK, paths, compliance, AI, remediation |
| Pentest AI | `pentest_ai` | Standard | Fast triage | ATT&CK, paths, AI, remediation |
| Strix | `strix` | Advanced | Web application | ATT&CK, paths, AI |
| Decepticon | `decepticon` | Advanced | Attack paths | ATT&CK, paths, compliance, AI |
| RTG Red OS Arsenal | `rtg_red_os_arsenal` | Standard | Infrastructure / DNS / email | ATT&CK, paths, compliance, remediation |

## Execution

1. Authorization and scope gate: the target must parse as a public hostname and
   the caller must confirm authorization.
2. Reconnaissance: the existing safe assessment (DNS, hosting, CMS, TLS, HTTP
   headers, redirects).
3. Deep validation: the existing standard or advanced VA tier (cookies/CORS,
   SPF/DMARC/CAA, methods, sensitive paths, TLS protocols, bounded port
   inventory).
4. Evidence normalization and cross-engine correlation.
5. ATT&CK mapping with deterministic keyword rules.
6. Attack-path hypotheses built from the mapped techniques.
7. Optional compliance context, remediation ordering and bounded AI review.
8. Structured JSON report.

## Advanced scanning

The Red Team page has an **Advanced scanning** toggle (on by default). It
upgrades any playbook to the advanced tier, so every deep check runs: TLS
protocol/cipher audit, TCP and UDP port inventory, vulnerability intelligence,
the bounded active web engine, attack-surface discovery, email posture, DNSSEC
posture, a DNS zone-transfer (AXFR) attempt, possible subdomain takeover, and
Host-header reflection. Each finding keeps its structured evidence. The
coverage ledger, the phases and the report record the tier that actually ran, and
a retest keeps the depth of the run it compares against.

The active web engine also statically traces inline JavaScript and event handlers
from browser-controlled sources (`location.hash`, `document.referrer`,
`postMessage` data and similar) into DOM or code sinks (`innerHTML`, `eval`,
`document.write`, jQuery HTML writes). Nothing is executed: a hit is a DOM XSS
candidate to confirm in a browser, and sanitized flows are not reported.

Subdomain discovery aggregates the free, keyless sources used by the
most-starred open-source enumerators (certificate transparency, certspotter,
AlienVault OTX, urlscan, HackerTarget, RapidDNS) plus a DNS wordlist. Every host
records the sources that named it, names are validated against the requested
domain, and a host is listed only after it resolves. The same enumerator is
available on its own through `POST /api/tools/subdomains` and the "Find
Subdomains" button on the Free Tools page.

## Thorough mode

The Red Team page also has a **Thorough mode** toggle. It implies the advanced
tier and widens every safe, read-only limit so a run can take its time:

| Limit | Standard | Thorough (desktop) | Thorough (hosted web) |
|---|---|---|---|
| TCP ports inventoried | 18 | top 100 | top 100 |
| Port connect timeout | 0.7 s | 0.5 s, 32 parallel | 0.5 s, 32 parallel |
| Active web requests | 60 | 600 | 180 |
| Crawled pages / parameters | 4 / 2 | 20 / 8 | 8 / 4 |
| Template probes / discovery paths | 6 / 20 | 24 / 200 | 12 / 60 |
| Subdomain candidates | 30 | 300 | 100 |
| Passive-source names | 120 | 600 | 300 |
| Certificate transparency | off | on | on |
| CVE product lookups (min CVSS) | 1 (7.0) | 8 (4.0) | 3 (6.0) |
| AXFR nameservers | 2 | all resolved | up to 4 |
| Takeover checks | 8 | 50 | 30 |

The hosted web deployment keeps a lower ceiling because the serverless function
has its own wall-clock limit; the desktop app has none. The profile never adds
intrusive behaviour, it only widens the existing passive and read-only checks.
The coverage ledger records the depth that actually ran, and a retest keeps it.

## MITRE ATT&CK mapping

Each rule links evidence text to a technique. A mapping means an attacker could
attempt that technique against the observed weakness; it never means the
technique was executed. Rules cover public-facing exploitation, JavaScript,
credentials in files, session theft, adversary-in-the-middle, brute force, valid
accounts, file discovery, host and network reconnaissance, phishing, remote
services, service discovery, server components and MFA interception.

A finding that matches no rule is returned under `unmapped_findings` with its
check id, severity, evidence and fix, so nothing is silently dropped. Every
technique and path references its supporting findings with their evidence.

## Evidence quality

Every finding is labelled with how it was obtained, and the summary counts them:

- **Verified:** the engine observed it directly and kept structured evidence.
- **Inferred:** version-based CVEs and heuristics that still need manual
  confirmation.
- **Unverified:** no structured evidence. These are listed by title in the
  report instead of being hidden, so an empty evidence field is never mistaken
  for proof.

The report, the PDF and the page all show the same three counts.

## Trend across saved runs

`GET /api/redteam/history/trend?hostname=...` summarises an asset's saved runs
oldest to newest: risk rating, finding and path counts per run, and an
improving / worsening / stable direction. The **Trend** button on each saved run
opens it. The direction is a triage hint, not a verdict: a shorter run can look
cleaner because it tested less, so compare the coverage ledger too.

## Scheduled red-team runs

The automation API (`POST /api/automation/jobs`) accepts `scope: "redteam"`.
Each scheduled run executes the Red Team Agent playbook with advanced scanning,
stores its findings with the run, and reuses the existing allowlist, owner token,
pause/resume and email alerts. The in-process scheduler is intentionally
disabled on the hosted web deployment because Vercel functions are ephemeral; it
runs in the desktop app and in self-hosted deployments with durable storage.

## Coverage ledger

Each report states what actually ran instead of assuming it:

- checks run and their types
- checks that failed, with the reason
- what was not tested and why: client-side JavaScript execution,
  authenticated business logic, source code and malware, credential attacks or
  exploitation, and (for standard-tier playbooks) the TLS protocol/cipher audit
  and TCP port inventory

A check that did not run is unknown, never clean.

## Attack paths

Paths chain techniques such as exposed artifact to credential recovery, or
weak session controls to session theft. Every path is returned with:

- `validated: false`
- `required_authorization: true`
- the supporting findings it came from
- a `safe_next_step`

They are hypotheses for an authorized tester, not proof of an exploit chain.

## Saved history

A signed-in run is saved to the account's history (the newest 50 per user) with
its full result. History is private to its owner: every read, export, retest and
delete is scoped to the signed-in user. Unauthenticated runs are not saved. With
ephemeral deployment storage the history resets with the instance.

## Report export

A saved run can be downloaded as a standalone HTML report (inline CSS, no
scripts, printable) or as a real PDF (standard Helvetica fonts, paginated,
written without a third-party package). Both keep the evidence, the coverage
ledger and any retest comparison.

## Retest

`POST /api/redteam/history/{run_id}/retest` re-runs the same playbook against
the same target and compares the new evidence with the saved run:

- each attack-path hypothesis becomes `still_supported`, `no_longer_supported`
  or `cannot_confirm` (no retest ran), with the supporting-finding count and
  severity before and after;
- findings are matched by fingerprint with the shared retest loop, which keeps
  the original evidence: `still_reproducible`, `fixed` or `cannot_confirm`;
- new paths and new findings are listed separately.

A retest never marks a path validated or fixed automatically; a human still
confirms it. It does not spend the free scan allowance, but the per-hour limit
and the scan slot still apply.

## Safety

- No exploit code, credential attacks, brute force, persistence, evasion or
  exfiltration.
- No target modification.
- No autonomous scope expansion.
- AI output is advisory and cannot create a confirmed finding.
- The same authorization, sign-in, rate-limit, scan-slot and free-allowance
  gates as a free scan apply.

## API

- `GET /api/redteam/playbooks`: public playbook catalogue.
- `POST /api/redteam/run` with `{"hostname": "...", "playbook": "strix", "confirmed_authorised": true}`.
- `GET /api/redteam/history`: the signed-in user's saved runs (summaries).
- `GET /api/redteam/history/{run_id}`: one saved run with its full result.
- `DELETE /api/redteam/history/{run_id}`: delete one saved run.
- `GET /api/redteam/history/{run_id}/report.html`: standalone HTML report.
- `GET /api/redteam/history/{run_id}/report.pdf`: PDF report.
- `POST /api/redteam/history/{run_id}/retest` with `{"confirmed_authorised": true}`.
