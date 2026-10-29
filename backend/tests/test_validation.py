import pytest
from app.core.validation import validate_target, TargetError


@pytest.mark.parametrize("url", [
    "http://localhost:3000",
    "http://127.0.0.1",
    "http://192.168.1.1",
    "http://169.254.169.254/latest/meta-data",
    "file:///etc/passwd",
    "ftp://example.com",
])
def test_blocked_targets(url):
    with pytest.raises(TargetError):
        validate_target(url)