# Cybersoft Shield 4.6.0

## Active web engine (desktop and deep web scans)

A shared, bounded active engine now runs in the desktop VA app and the advanced web scan:

- **Same-origin crawler** follows links, forms, sitemap entries, and JavaScript endpoint strings, and inventories query and GET-form parameters.
- **OpenAPI/Swagger import** parses exposed API documents into an endpoint and parameter inventory. GraphQL introspection is summarized when an endpoint is discovered.
- **Evidence templates** match exposed configuration and metadata by path, status, and validated body content. Findings never echo file contents.
- **Differential verifier** compares a benign control value with one marker payload per GET parameter and reports raw reflection, database error signatures, or a substantial response change as candidates for manual confirmation.

## Safety boundaries

- Only the exact scanned origin (scheme, host, and port) is requested.
- A hard request budget bounds every assessment.
- Only GET parameters are fuzzed, plus one GraphQL introspection POST.
- Credential, session, payment, and state-changing parameters and paths are skipped.
- Findings are evidence of a candidate issue, not proof of exploitation.

## Desktop

- The VA app runs the active engine with a larger request budget on the operator's PC, using its own pinned socket transport.
- Version 4.6.0 bundles the active engine module in the Windows and Linux builds.

## Web

- The advanced web scan runs a smaller active assessment (four pages, two parameters, thirty requests) so it stays within a serverless request budget.

## Limits

Crawling and differential checks cannot reach JavaScript-rendered routes without a browser engine. Stored, blind, and out-of-band vulnerabilities need a callback service and authenticated sessions, and are not covered here.
