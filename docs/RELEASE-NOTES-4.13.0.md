# Cybersoft Shield 4.13.0

## Webroot Guard removed

Webroot Guard is no longer part of the product. The desktop VA application
remains, and the webroot/webshell indicator engine it shares is unchanged.

- The Guard desktop app, its local webroot agent, launcher scripts and build
  files are removed from the repository and from the release artifacts.
- The installer now ships only the Desktop VA application and no longer creates
  Guard shortcuts.
- Upgrading removes an existing `CybersoftShieldGuard.exe` and its Start Menu
  and desktop shortcuts.
- The `/api/desktop/guard/*` download endpoints are removed (they return 404).
- The download page and documentation no longer mention Guard.

## If you used Guard

Your Guard baselines, reports and event logs under `~/.cybersoft-shield/` are
kept until you uninstall and choose to delete your data. Back them up first if
you want to keep them; the VA app does not read them.

## Scan engine

The VA scanner keeps its webshell, backdoor and malware indicator checks in
ZIP/source audits and Deep web scans, so removing the Guard app does not reduce
what a VA scan detects.
