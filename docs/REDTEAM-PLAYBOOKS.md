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
