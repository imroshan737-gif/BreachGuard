from app.scanner.cors import EVIL_ORIGIN, analyze_cors

URL = "https://example.com"


def test_reflected_origin_with_credentials_is_high():
    f = analyze_cors(URL, EVIL_ORIGIN, "true")
    assert f[0].severity.value == "high"


def test_reflected_origin_without_credentials_is_low():
    f = analyze_cors(URL, EVIL_ORIGIN, None)
    assert f[0].severity.value == "low"


def test_no_cors_headers_means_no_finding():
    assert analyze_cors(URL, None, None) == []