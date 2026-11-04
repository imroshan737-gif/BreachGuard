from app.core.models import Confidence, Severity
from app.scanner.api_probe import (
    analyze_json,
    classify,
    should_probe,
    supabase_tables_from_calls,
)


def test_analyze_json_keeps_field_names_not_values():
    r = analyze_json('[{"id": 1, "email": "a@b.com"}]')
    assert r == {"count": 1, "fields": ["email", "id"]}
    assert "a@b.com" not in str(r)


def test_empty_or_non_json_is_ignored():
    assert analyze_json("[]") is None
    assert analyze_json("<html>") is None


def test_admin_path_with_sensitive_fields_is_high():
    sev, conf, sens = classify("/api/admin/users", ["id", "email"])
    assert sev == Severity.HIGH and conf == Confidence.LIKELY and sens == ["email"]


def test_plain_public_data_is_not_reported():
    assert classify("/api/posts", ["id", "title"]) is None


def test_risky_paths_are_never_probed():
    assert should_probe("/api/logout") is False
    assert should_probe("/api/items") is True


def test_supabase_tables_come_from_real_calls():
    calls = [
        {"url": "https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles"},
        {"url": "https://abcdefghijklmnopqrst.supabase.co/rest/v1/rpc/do_thing"},
        {"url": "https://example.com/rest/v1/posts"},
    ]
    assert supabase_tables_from_calls(calls) == {"profiles"}