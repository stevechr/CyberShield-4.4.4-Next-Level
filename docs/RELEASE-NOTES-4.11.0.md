# Cybersoft Shield 4.11.0

## Three scan tiers

The desktop scan page now offers exactly three tiers, and each one builds on the last:

- **Basic** is the fast web baseline: TLS, redirects, security headers and the standard web checks.
- **Standard** adds the common-port inventory plus the deeper header, cookie, CORS and TLS checks.
- **Deep** adds the full web audit: external attack surface, email posture, exposed paths, CMS and
  technology checks, vulnerability intelligence, and the bounded active assessment engine.

Legacy names still work for scheduled jobs and command-line calls: `advanced`, `was`, `vmdr` and
`full` map to Deep, and the internal `exhaustive` port sweep is kept for the CLI only.

## Credentials for protected pages

A new **Credentials…** button on the scan page supports:

- HTTP Basic auth
- Bearer token
- A raw Cookie header
- Form login: one POST to the login page, then the returned session cookies are used for the scan

Credentials live in memory for that scan only. They are never written to a report, a history
profile or a project file.

## Scan history and projects

Every finished scan is saved automatically as a local profile under your user folder:

- A new **Scan History & Projects** page lists saved profiles with target, tier, findings and risk.
- Open a profile back into the results table, delete one, or clear the whole history.
- **Save project** writes all profiles into one project file, and **Open project** imports them on
  another machine, in the same spirit as a Burp project file.

Deleting history entries never touches saved project files.

## Limits

- Form login expects a classic login form; JavaScript-only sign-in, SSO and CAPTCHA flows need a
  cookie or token instead.
- Scheduled scans do not store credentials.
- A local project file contains full scan reports, so treat it like any other assessment evidence.
