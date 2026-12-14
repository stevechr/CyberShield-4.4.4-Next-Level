"""Engine registry, retry and pipeline tests, fully offline."""
import pytest

from app.engine_registry import REGISTRY, EngineRegistry, EngineSpec


def fresh_registry():
    registry = EngineRegistry()
    registry.register(EngineSpec("alpha", "web", "first"))
    registry.register(EngineSpec("beta", "discovery", "second", max_retries=2))
    return registry


def test_register_and_list_engines():
    registry = fresh_registry()
    assert [spec.name for spec in registry.list()] == ["alpha", "beta"]
    assert [spec.name for spec in registry.list("web")] == ["alpha"]
    assert registry.get("beta").max_retries == 2
    assert registry.get("missing") is None


def test_register_rejects_duplicates_and_bad_names():
    registry = fresh_registry()
    with pytest.raises(ValueError):
        registry.register(EngineSpec("alpha", "web"))
    with pytest.raises(ValueError):
        registry.register(EngineSpec("Bad-Name", "web"))
    with pytest.raises(ValueError):
        registry.register(EngineSpec("gamma", "web", max_retries=-1))


def test_builtin_registry_contains_the_real_engines():
    names = {spec.name for spec in REGISTRY.list()}
    assert {"surface", "active_web", "vulnintel", "email", "cms", "source_audit"} <= names


def test_run_retries_transient_failures_then_succeeds():
    registry = fresh_registry()
    calls = {"count": 0}

    def flaky():
        calls["count"] += 1
        if calls["count"] == 1:
            raise TimeoutError("slow")
        return {"ok": True}

    outcome = registry.run("beta", flaky)
    assert outcome["status"] == "ok"
    assert outcome["attempts"] == 2
    assert outcome["result"] == {"ok": True}
    assert calls["count"] == 2


def test_run_stops_after_retries_are_exhausted():
    registry = fresh_registry()

    def always_offline():
        raise OSError("offline")

    outcome = registry.run("alpha", always_offline)
    assert outcome["status"] == "failed"
    assert outcome["attempts"] == 2  # 1 try + 1 retry
    assert outcome["error"] == "OSError"


def test_run_does_not_retry_programming_errors():
    registry = fresh_registry()
    calls = {"count": 0}

    def broken():
        calls["count"] += 1
        raise ValueError("bad input")

    outcome = registry.run("beta", broken)
    assert outcome["status"] == "failed"
    assert outcome["attempts"] == 1
    assert calls["count"] == 1


def test_run_requires_a_registered_engine():
    with pytest.raises(KeyError):
        fresh_registry().run("missing", lambda: None)


def test_run_pipeline_merges_results_and_reports_gaps():
    registry = fresh_registry()

    def alpha(_context):
        return {"found": ["a"]}

    outcome = registry.run_pipeline(["alpha", "beta", "missing"], {"alpha": alpha}, context={"target": "x"})
    assert outcome["completed"] == ["alpha"]
    assert outcome["results"]["alpha"]["result"] == {"found": ["a"]}
    assert outcome["results"]["beta"]["status"] == "missing_implementation"
    assert outcome["results"]["missing"]["status"] == "unknown_engine"


def test_run_pipeline_can_stop_on_first_failure():
    registry = fresh_registry()

    def failing(_context):
        raise ValueError("stop")

    def never(_context):
        raise AssertionError("must not run")

    outcome = registry.run_pipeline(["alpha", "beta"], {"alpha": failing, "beta": never},
                                    continue_on_error=False)
    assert outcome["results"]["alpha"]["status"] == "failed"
    assert "beta" not in outcome["results"]
