import base64
import json

from app.scanner.js_secrets import _scan_text


def _jwt(payload: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(payload)}.{'x' * 20}"


def test_aws_key_detected_and_redacted():
    key = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
    findings = _scan_text(f'const k = "{key}";', "https://example.com/app.js")
    assert len(findings) == 1
    assert key not in findings[0].evidence  # full secret never stored


def test_supabase_service_role_is_critical():
    token = _jwt({"iss": "supabase", "role": "service_role", "ref": "abcd"})
    findings = _scan_text(f'createClient("u", "{token}")', "https://example.com/app.js")
    assert findings[0].severity.value == "critical"
    assert token not in findings[0].evidence


def test_supabase_anon_is_info():
    token = _jwt({"iss": "supabase", "role": "anon", "ref": "abcd"})
    findings = _scan_text(f'createClient("u", "{token}")', "https://example.com/app.js")
    assert findings[0].severity.value == "info"


def test_clean_text_has_no_findings():
    assert _scan_text("console.log('hello world')", "https://example.com/app.js") == []