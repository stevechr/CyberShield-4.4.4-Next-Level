# Release 4.4.9

- Adds an optional, bounded login-aware website check: one standard HTTPS login form and one chosen page on the exact scanned hostname.
- Credentials and session cookies are used temporarily, then discarded. They are excluded from displayed results and exported reports.
- JavaScript-only, federated, CAPTCHA, and multi-step login flows are reported as unsupported.
- Fixes desktop report export when the chosen save location includes folders that do not exist yet. Export verifies the written file.
