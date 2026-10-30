import base64
import json

from app.scanner.baas import extract_supabase_info


def _jwt(payload: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(payload)}.{'x' * 20}"


def test_extracts_ref_key_and_tables():
    token = _jwt({"iss": "supabase", "role": "anon"})
    text = (
        f'createClient("https://abcdefghijklmnopqrst.supabase.co", "{token}");'
        ' sb.from("profiles").select("*"); sb.from("posts").select("*");'
    )
    info = extract_supabase_info(text)
    assert info["refs"] == {"abcdefghijklmnopqrst"}
    assert token in info["anon_keys"]
    assert info["tables"] == {"profiles", "posts"}


def test_service_role_is_not_used_as_anon_key():
    token = _jwt({"iss": "supabase", "role": "service_role"})
    info = extract_supabase_info(f'x = "{token}"')
    assert info["anon_keys"] == set()


def test_non_supabase_text_finds_nothing():
    info = extract_supabase_info('fetch("https://example.com/api")')
    assert info["refs"] == set()
    assert info["tables"] == set()