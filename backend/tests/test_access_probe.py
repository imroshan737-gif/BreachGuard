from app.scanner.access_probe import cookie_header, should_flag


def test_cookie_header_filters_by_domain():
    state = {"cookies": [
        {"name": "a", "value": "1", "domain": "example.com"},
        {"name": "b", "value": "2", "domain": "other.com"},
    ]}
    assert cookie_header(state, "example.com") == "a=1"


def test_cookie_header_handles_none():
    assert cookie_header(None, "example.com") == ""


def test_admin_path_reachable_by_low_privilege_is_flagged():
    assert should_flag("/api/admin/users", True, ["id", "email"]) == ["email"]


def test_non_admin_path_is_never_flagged():
    assert should_flag("/api/posts", True, ["id"]) is None


def test_unreachable_path_is_not_flagged():
    assert should_flag("/api/admin/users", False, ["email"]) is None