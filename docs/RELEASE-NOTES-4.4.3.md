# CyberSoft Shield 4.4.3 — Branded VAPT Report Export

## Report presentation
- Added a branded report header with the CyberSoft Shield logo and navy/blue visual identity to HTML reports.
- Added severity colour coding and summary counters for Critical, High, Medium, Low and Informational findings.
- Updated PDF output with a coloured title band, vector shield mark, severity-coloured finding markers, summary counters and page numbering.
- Kept three report variants: Scan Only, With Recommendations, and Without Recommendations.

## Export workflow
- Added a Download / Export dropdown to the desktop report toolbar.
- Dropdown groups PDF, HTML, CSV and JSON exports, each with the three report variants.
- Applied the same dropdown workflow to the ZIP/source audit, asset inventory and scheduled scan report areas.
- CSV columns now match the selected report variant.

## Validation
- Python syntax compilation passed.
- Backend and desktop test suite: 72 passed.
- Generated sample PDF, HTML and CSV reports for all three variants.

## Notes
- Scan results and severity classifications are unchanged; this release changes report presentation and export selection only.

## Desktop application packaging
- Updated Desktop VA application version to 4.4.3 so desktop update/version APIs report the current release.
- Added the CyberSoft Shield logo as a runtime application icon for Desktop VA and Webroot Guard.
- Added local Windows PowerShell and Linux build scripts for PyInstaller packaging.
- Updated the multi-platform GitHub Actions workflow to embed the logo and create native builds with SHA-256 manifests.
- Refreshed desktop build instructions and the standalone source bundle.

## Validation scope
- Backend and desktop tests: 71 passed.
- Native Windows/macOS binaries require builds on their target operating systems and are not included in this Linux-created source archive.
