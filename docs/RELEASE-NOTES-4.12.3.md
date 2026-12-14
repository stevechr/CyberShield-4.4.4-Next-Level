# Cybersoft Shield 4.12.3

## Uninstall now cleans up fully

The uninstaller removes the entire application folder, including files the app
created after installation (downloaded updates, backups and leftovers). A
reinstall into the same path no longer fails because of them.

- **Prompt on uninstall:** you are asked whether to also remove your settings,
  scan history, saved projects and license data in
  `%USERPROFILE%\.cybersoft-shield`. Choose Yes for a complete removal, No to
  keep them for a future install.
- **Silent uninstall** (`/VERYSILENT`) never shows the prompt and keeps your
  data.
- **Running apps are closed** by the installer and uninstaller instead of
  failing on locked files.
- **Stale update leftovers** (`*.new`, `*.bak`, `*.old`) are removed before an
  install, so an interrupted update cannot block a reinstall.

## Installer version

The setup program now takes its version from the project `VERSION` file
instead of a hardcoded value that had drifted to 4.10.0.
