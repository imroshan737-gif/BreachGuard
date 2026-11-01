from app.scanner.preflight import classify_response


def test_vercel_missing_deployment_fails():
    state, msg = classify_response(404, {"X-Vercel-Error": "DEPLOYMENT_NOT_FOUND"})
    assert state == "fail"


def test_plain_404_fails():
    assert classify_response(404, {})[0] == "fail"


def test_server_error_fails():
    assert classify_response(503, {})[0] == "fail"


def test_forbidden_warns_but_continues():
    assert classify_response(403, {})[0] == "warn"


def test_redirect_warns():
    assert classify_response(301, {"Location": "https://www.example.com/"})[0] == "warn"


def test_ok_site_passes():
    assert classify_response(200, {}) == ("ok", "")