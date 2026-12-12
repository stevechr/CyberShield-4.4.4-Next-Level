# Cybersoft Shield 4.5.1

## Memory-aware scan engines

- Desktop VA now chooses a bounded network worker count from available physical/container memory. 6–8 GB systems use a modest pool, with fewer workers when available memory is low.
- Subnet discovery lazily generates at most 256 addresses instead of first materializing the entire network range. Large CIDR inputs no longer create a potentially huge in-memory address list.
- Source-folder audits walk directories incrementally and prune dependency, cache, version-control, and symlinked directories before traversal.
- Online deep scans, uploaded source archives, and uploaded file scans share a process-wide memory-aware concurrency gate. Busy instances return a retryable response instead of accepting more memory-heavy work.
- ZIP analysis and ClamAV calls run outside the async request loop so a scan does not freeze other web requests.

## Scan coverage

Baseline, Deep, and Full web scopes remain available. Desktop VA retains its web, LAN, CIDR, source/ZIP, and local compliance checks. Scan results still require human review and only targets owned by the operator or explicitly authorized for assessment should be scanned.

## Limits

The worker budget uses operating-system and container memory reporting, with a conservative fallback when that information is unavailable. It bounds concurrent work; it cannot guarantee a particular scan speed or compensate for other applications consuming system memory. Local AI model RAM requirements are controlled by the configured model server.
