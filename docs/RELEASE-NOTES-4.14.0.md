# Cybersoft Shield 4.14.0

## One desktop download per platform

- **Windows:** the setup installer only. The standalone `.exe` download is
  removed from the download page, from the release assets, and from the
  `/api/desktop/download/windows` endpoint (now 404).
- **Linux:** the app archive, unchanged.
- In-app updates on Windows use the setup installer, as before.

## Desktop branding

- The title bar now reads **Cybersoft Shield | Vulnerability Scanner** instead
  of "Desktop Security Scanner", with the motto
  **STAY AWARE. DEFEND WITH CARE.** underneath.
- The window title and About dialog use the same "Vulnerability Scanner" name.
- The sidebar is wider (288 px), so the full **CYBERSOFT SHIELD** name is
  visible next to the logo instead of being cut off.
- Under the name the subtitle is now **ENTERPRISE**; "VA SUITE" is removed.

## Notes

- The VA webshell, backdoor and malware indicator engine is unchanged.
- If you already have a standalone `CybersoftShieldVA.exe`, it keeps working;
  it is simply no longer offered for download or used for updates.
