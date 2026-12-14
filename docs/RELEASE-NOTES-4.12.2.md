# Cybersoft Shield 4.12.2

## Update check is more resilient

"Check for Updates" could fail with *Could not reach the update server* even
when an update existed. The check now tries several sources instead of one:

1. The server saved in Preferences.
2. The official update server (`cybersoftshield.com`).
3. The public GitHub Releases page for the project.

So a stale server setting, a broken DNS resolver, or a temporarily unavailable
website no longer blocks updates. Downloads from the GitHub fallback are still
checked against the SHA-256 checksums published in the release, and an update
without a published checksum is refused.

## Clearer error message

When every source fails, the dialog now lists the reason for each one and
points to the download page and the GitHub releases page, instead of only
saying the server could not be reached.

## Note for 4.11 users

The updater fix ships in 4.12.2, so a 4.11 install cannot update itself to get
it. Install 4.12.2 once from the setup installer or the download page; later
updates work normally.
