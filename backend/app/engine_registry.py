"""Plugin registry and bounded runner for Cybersoft Shield engines.

Engines stay independent modules; this registry gives them one catalog, a
shared retry policy and a pipeline runner. Adding an engine means registering a
spec and passing its callable to ``run`` or ``run_pipeline``.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")


@dataclass(frozen=True)
class EngineSpec:
    name: str
    category: str
    description: str = ""
    max_retries: int = 1
    timeout_seconds: float | None = None


class EngineRegistry:
    """Name-indexed engine catalog with retries and a pipeline runner."""

    def __init__(self):
        self._engines: dict[str, EngineSpec] = {}

    def register(self, spec: EngineSpec) -> EngineSpec:
        if not _NAME_RE.match(spec.name or ""):
            raise ValueError("Engine names use lowercase letters, digits and underscores.")
        if spec.name in self._engines:
            raise ValueError(f"Engine '{spec.name}' is already registered.")
        if spec.max_retries < 0:
            raise ValueError("max_retries must be zero or more.")
        self._engines[spec.name] = spec
        return spec

    def get(self, name: str) -> EngineSpec | None:
        return self._engines.get(name)

    def list(self, category: str | None = None) -> list[EngineSpec]:
        specs = [self._engines[name] for name in sorted(self._engines)]
        return [spec for spec in specs if category is None or spec.category == category]

    def run(self, name: str, func, *args, retries: int | None = None,
            retry_on: tuple[type[BaseException], ...] = (OSError, TimeoutError),
            **kwargs) -> dict:
        """Call one engine, retrying only transient failures."""
        spec = self._engines.get(name)
        if spec is None:
            raise KeyError(f"Engine '{name}' is not registered.")
        attempts_allowed = (spec.max_retries if retries is None else max(0, int(retries))) + 1
        started = time.monotonic()
        last_error = ""
        for attempt in range(1, attempts_allowed + 1):
            try:
                result = func(*args, **kwargs)
                return {"engine": name, "status": "ok", "attempts": attempt,
                        "duration_ms": int((time.monotonic() - started) * 1000),
                        "result": result, "error": None}
            except retry_on as exc:
                last_error = type(exc).__name__
            except Exception as exc:
                return {"engine": name, "status": "failed", "attempts": attempt,
                        "duration_ms": int((time.monotonic() - started) * 1000),
                        "result": None, "error": type(exc).__name__}
        return {"engine": name, "status": "failed", "attempts": attempts_allowed,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "result": None, "error": last_error}

    def run_pipeline(self, names: list[str], implementations: dict, context=None,
                     continue_on_error: bool = True) -> dict:
        """Run engines in order, merging each result into one report."""
        shared = context if context is not None else {}
        results: dict[str, dict] = {}
        for name in names:
            if name not in self._engines:
                results[name] = {"engine": name, "status": "unknown_engine", "attempts": 0,
                                 "duration_ms": 0, "result": None, "error": "not_registered"}
                continue
            func = implementations.get(name)
            if not callable(func):
                results[name] = {"engine": name, "status": "missing_implementation", "attempts": 0,
                                 "duration_ms": 0, "result": None, "error": "no_callable"}
                continue
            outcome = self.run(name, func, shared)
            results[name] = outcome
            if outcome["status"] != "ok" and not continue_on_error:
                break
        completed = [name for name, row in results.items() if row["status"] == "ok"]
        return {"results": results, "completed": completed,
                "failed": [name for name, row in results.items() if row["status"] not in ("ok",)]}


REGISTRY = EngineRegistry()

_BUILTIN_SPECS = (
    EngineSpec("surface", "discovery", "DNS inventory, resolving subdomains and ASN ownership."),
    EngineSpec("wordlist", "discovery", "Bounded path discovery with soft-404 filtering."),
    EngineSpec("active_web", "web", "Crawl, template evidence, API import and parameter checks."),
    EngineSpec("webtests", "web", "Open redirect, traversal/SSRF surface, CSRF, sensitive data."),
    EngineSpec("cms", "web", "CMS fingerprinting, plugin/theme and dependency inventory."),
    EngineSpec("vulnintel", "intelligence", "CPE matching with NVD, EPSS and CISA KEV enrichment."),
    EngineSpec("email", "email", "Exchange endpoint exposure, DKIM/MTA-STS/TLS-RPT and SMTP."),
    EngineSpec("source_audit", "source", "ZIP and source-folder static analysis."),
    EngineSpec("malware", "source", "Malware and webshell indicator scanning."),
)

for _spec in _BUILTIN_SPECS:
    REGISTRY.register(_spec)
