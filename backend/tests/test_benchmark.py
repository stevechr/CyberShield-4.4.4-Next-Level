"""Benchmark regression gate: the real engines must keep detecting every planted signal."""
from benchmark.ground_truth import CLEAN_PATHS, EXPECTED
from benchmark.runner import render_markdown, run_benchmark


def test_benchmark_meets_recall_and_precision_gates():
    report = run_benchmark()
    assert report["expected"] == len(EXPECTED)
    assert report["recall"] == 1.0, f"missed: {report['missed']}"
    assert report["clean_endpoint_false_positives"] == 0, report["false_positives"]
    markdown = render_markdown(report)
    assert "Recall" in markdown and "False positives" in markdown


def test_benchmark_target_has_clean_controls():
    # The benchmark is only meaningful if it contains endpoints with no planted
    # weakness that a scanner could mistake for one.
    assert {"/", "/safe", "/api/users/1"} <= CLEAN_PATHS
