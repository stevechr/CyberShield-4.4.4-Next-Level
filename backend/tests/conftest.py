import pytest

from app import ratelimit


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    """Each test starts with an empty in-memory rate limiter.

    The limiter is module-global, so without this one test's requests would
    count against another test's limits.
    """
    ratelimit._BUCKETS.clear()
    yield
    ratelimit._BUCKETS.clear()
