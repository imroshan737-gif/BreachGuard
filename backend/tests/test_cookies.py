from app.scanner.cookies import analyze_set_cookie

URL = "https://example.com"


def _by_id(findings):
    return {f.id: f for f in findings}


def test_xsrf_httponly_is_info():
    f = _by_id(analyze_set_cookie("XSRF-TOKEN=abc; Path=/; Secure; SameSite=Lax", URL))
    assert f["CKE-XSRF-TOKEN-httponly"].severity.value == "info"


def test_session_cookie_missing_httponly_is_medium():
    f = _by_id(analyze_set_cookie("session_id=abc; Path=/; Secure; SameSite=Lax", URL))
    assert f["CKE-session_id-httponly"].severity.value == "medium"


def test_fully_secured_cookie_has_no_findings():
    raw = "session_id=abc; Path=/; Secure; HttpOnly; SameSite=Strict"
    assert analyze_set_cookie(raw, URL) == []