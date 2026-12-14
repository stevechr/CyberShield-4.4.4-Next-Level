"""CLI: python -m benchmark.run_benchmark [--json]"""
from __future__ import annotations

import json
import sys

from benchmark.runner import render_markdown, run_benchmark


def main(argv: list[str]) -> int:
    report = run_benchmark()
    if "--json" in argv:
        print(json.dumps(report, indent=2))
    else:
        print(render_markdown(report))
    return 0 if report["recall"] == 1.0 and report["clean_endpoint_false_positives"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
