# Cybersoft Shield 4.7.0

## Verified in-app updates (Desktop VA and Webroot Guard)

Both desktop apps can now update themselves from inside the app:

- **Startup check:** each app checks once a day and asks before downloading anything. It stays silent when offline.
- **Update button:** the Desktop VA sidebar button and the Webroot Guard title-bar or Help menu item run the same check on demand.
- **No downgrades:** an update is offered only when the published version is strictly newer.
- **Verified download:** updates stream with progress and must match the SHA-256 hash published by `https://cybersoftshield.com/api/desktop/version`. Plain HTTP is refused, except localhost for development.
- **Proper install path:** on Windows the guided setup performs the upgrade, so Program Files installs work with a normal UAC prompt. Portable builds replace themselves after exit, and Linux replaces the binary.
- **No nagging:** a declined version is remembered, while the manual button still offers it.

## Update server

- The default update server is `https://cybersoftshield.com`.
- `/api/desktop/version` now publishes the setup installer hash and the Webroot Guard Windows and Linux hashes, so both apps can verify what they download.
- Source bundles include the shared `updater.py`.

## Desktop

- Version 4.7.0 bundles the update support in the Windows and Linux builds.
- The Windows guided setup installs both Desktop VA and Webroot Guard.
- The Linux Desktop VA build now includes the backend modules it needs, fixing a startup error in earlier Linux builds.

## Limits

- An update needs a working internet connection and, on Windows, the user's consent at the UAC prompt.
- A binary that sits in a folder the user cannot write to must be updated through the setup installer.
