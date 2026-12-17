# Security policy and product boundaries

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the Cybersoft Shield maintainers before public disclosure. Include the affected version, reproduction steps, impact, and relevant logs with secrets removed. Do not submit real customer data or malware samples through the public scanner.

## Safe use

- Scan only systems you own or have explicit permission to assess.
- The hosted scanner is designed for public hostnames and rejects private, loopback, link-local, and other non-global DNS answers.
- Deep and Full scans make more requests and may inventory common TCP ports. They are rate- and concurrency-limited. Operators may disable Full scans before public exposure.
- The desktop tool supports private/LAN targets by design. Its operator is responsible for authorization and scope.
- Do not use the scanner to disrupt services, bypass access controls, or access data that is not yours.

## Detection limitations

Static patterns and entropy are indicators, not proof of malware. ClamAV is optional. When ClamAV is unavailable, files without detected indicators receive an `inconclusive` verdict, never a clean verdict. A clean signature scan is not a guarantee against unknown, packed, encrypted, or fileless threats. Website checks are bounded, mostly unauthenticated external checks; they do not replace authenticated penetration testing, source review, endpoint monitoring, or incident response.

## Desktop update trust

The current desktop updater compares the downloaded artifact's SHA-256 digest with a digest served by the same origin. This detects accidental corruption but does not provide independent publisher authenticity if the update origin or deployment account is compromised. Do not treat this as code signing. Signed release artifacts with an embedded public-key verification step remain a release-hardening requirement before broad enterprise distribution.

## Two-factor authentication

Accounts can add a TOTP second factor (any authenticator app) with ten one-time recovery codes. When it is on, a password, email sign-in link, Google sign-in or password reset is not enough: a session is created only after a valid code. Codes are single-use, and an admin can reset the factor for an account that lost its device. The TOTP secret is stored server-side, so protect database access as you would a password.

## Data handling

The application does not create user accounts or persist scan results. Uploaded files are not intentionally retained by application code. Multipart parsing and hosting infrastructure may temporarily buffer uploads; deployers must review their platform's temporary-storage, logging, and retention behavior.
