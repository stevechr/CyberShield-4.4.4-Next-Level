# Cybersoft Shield 4.9.0

## Coverage ledger

Reports now state how much of the target was actually tested, not just what was found:

- A new ledger groups parameters, discovery paths, forms, subdomains, ports and source files into tested and untested counts.
- Every untested count carries a reason: request budget, state-changing form, subdomain not scanned, archive cap, nested archive.
- The headline reads "X of Y assets tested (P%), Z not tested" in the HTML and PDF reports, and the full ledger is in the HTML report and the JSON export.
- Untested assets are labelled unknown, never clean.

## Report bundle (ZIP)

The export menu has a new **Report bundle (ZIP)** entry with all three report styles:

- HTML, PDF, JSON and CSV reports in one archive.
- `evidence.json` with the proof for each finding and `coverage.md` with the ledger.
- `manifest.json` records the SHA-256 of every file plus a combined integrity hash, so a customer can confirm the report is the one that was produced.

## Retest and verify fixes

A new **Retest & Verify Fixes** page:

- Load the earlier JSON report and the fresh re-scan.
- Each finding is marked still reproducible, fixed, or cannot confirm.
- A human verdict can override the automatic state, and the original evidence is kept.
- Export the result as Markdown for the customer.

## Device-bound licensing (optional)

- Help > License activation binds a license to this device, with seat limits, a heartbeat, deactivation and a 7-day offline grace.
- Enforcement is off by default: the app stays free unless the deployment sets `CS_REQUIRE_LICENSE=1`.

## Verified in-app updates

- Both desktop apps check for updates at startup once a day or from the update button.
- Updates are SHA-256 verified, never downgraded, and installed through the Windows setup or the platform binary.

## Limits

- The ledger counts what the scan discovered. Assets it never found are outside it by nature.
- A "fixed" retest verdict means the finding was absent from the re-scan, so retest with the same or wider scope before closing it.
- macOS artifacts are not code-signed or notarized in this free pipeline.
