"""Ground truth for the benchmark target.

Each entry is a signal that is deliberately planted in ``vulnerable_app`` and
that a capable scanner must report. Matchers are intentionally narrow
(check id plus parameter or path) so a finding cannot satisfy an entry by
accident.
"""

EXPECTED = [
    {
        "id": "reflected-xss",
        "check_ids": {"ACT-PARAM"},
        "title": "Reflected input",
        "param": "q",
    },
    {
        "id": "sql-error",
        "check_ids": {"ACT-PARAM"},
        "title": "SQL error signature",
        "param": "id",
    },
    {
        "id": "open-redirect",
        "check_ids": {"WEB-REDIRECT"},
        "path": "/redirect",
    },
    {
        "id": "path-traversal",
        "check_ids": {"WEB-TRAVERSAL"},
        "path": "/download",
    },
    {
        "id": "ssrf-surface",
        "check_ids": {"WEB-SSRF"},
        "path": "/fetch",
    },
    {
        "id": "xxe",
        "check_ids": {"WEB-XXE"},
        "path": "/xml",
    },
    {
        "id": "exposed-dotenv",
        "check_ids": {"ACT-DISC"},
        "path": "/.env",
    },
    {
        "id": "exposed-admin",
        "check_ids": {"ACT-DISC"},
        "path": "/admin/",
    },
    {
        "id": "secret-in-response",
        "check_ids": {"WEB-DATA"},
        "path": "/.env",
    },
    {
        "id": "csrf-less-form",
        "check_ids": {"WEB-CSRF"},
    },
    {
        "id": "upload-form-without-token",
        "check_ids": {"WEB-UPLOAD"},
    },
]

# Endpoints with no planted weakness. A low-or-higher finding whose evidence
# points here is a false positive. Informational reflections are excluded from
# that count by the runner.
CLEAN_PATHS = {"/", "/safe", "/api/users/1"}

# Paths the runner probes through the wordlist.
BENCHMARK_WORDLIST = ["admin/", ".env", "missing.txt"]
