import fakeredis

import app.core.quota as quota


def setup_function():
    quota._redis = fakeredis.FakeRedis(decode_responses=True)


def test_within_limits_returns_none():
    for _ in range(5):
        assert quota.check_and_consume("u1", active=False) is None


def test_hourly_limit_is_enforced():
    for _ in range(5):
        quota.check_and_consume("u1", active=False)
    assert quota.check_and_consume("u1", active=False) is not None


def test_active_scan_limit_is_separate_and_stricter():
    for _ in range(3):
        assert quota.check_and_consume("u2", active=True) is None
    assert quota.check_and_consume("u2", active=True) is not None


def test_limits_are_per_user():
    for _ in range(5):
        quota.check_and_consume("a", active=False)
    assert quota.check_and_consume("b", active=False) is None