from app.agent.rules import analyze
from app.core.models import Confidence, Finding, Severity


def _f(fid, sev=Severity.MEDIUM, conf=Confidence.CONFIRMED, evidence="e", title="t"):
    return Finding(
        id=fid, title=title, severity=sev, confidence=conf,
        url="https://example.com/", description="d",
        evidence=evidence, remediation="r",
    )


def test_exposed_secret_outranks_missing_headers():
    out = analyze(
        [_f("HDR-group"), _f("JS-SECRET-1", Severity.HIGH, Confidence.LIKELY)], {}
    )
    assert out["top_priorities"][0]["finding_id"] == "JS-SECRET-1"


def test_info_and_expected_findings_are_not_priorities():
    out = analyze(
        [
            _f("JS-SUPABASE-ANON-x", Severity.INFO),
            _f("STK-checklist", Severity.INFO),
            _f("CKE-XSRF-TOKEN-httponly", Severity.LOW),
            _f("HDR-group"),
        ],
        {},
    )
    assert [p["finding_id"] for p in out["top_priorities"]] == ["HDR-group"]


def test_at_most_three_priorities():
    out = analyze([_f(f"ZAP-{i}") for i in range(5)], {})
    assert len(out["top_priorities"]) == 3


def test_vercel_header_snippet_has_only_missing_headers():
    f = _f(
        "HDR-group",
        evidence="GET https://example.com/ returned a response without: x-content-type-options, referrer-policy.",
    )
    snippet = analyze([f], {"stack": ["Vercel"]})["per_finding"]["HDR-group"]["fix_snippet"]
    assert "X-Content-Type-Options" in snippet and "Referrer-Policy" in snippet
    assert "Strict-Transport-Security" not in snippet
    assert '"source": "/(.*)"' in snippet


def test_csrf_cookie_is_marked_as_expected():
    out = analyze([_f("CKE-XSRF-TOKEN-httponly", Severity.LOW)], {})
    assert out["per_finding"]["CKE-XSRF-TOKEN-httponly"]["likely_false_positive"] is True


def test_anon_key_plus_open_table_are_connected():
    out = analyze(
        [_f("JS-SUPABASE-ANON-ab12", Severity.INFO), _f("SBP-profiles", Severity.HIGH)],
        {},
    )
    assert set(out["related"][0]["finding_ids"]) == {"JS-SUPABASE-ANON-ab12", "SBP-profiles"}
    assert "public.profiles" in out["per_finding"]["SBP-profiles"]["fix_snippet"]
    assert out["per_finding"]["JS-SUPABASE-ANON-ab12"]["likely_false_positive"] is True


def test_unsafe_table_name_never_reaches_the_sql_snippet():
    out = analyze([_f("SBP-x; drop table users", Severity.HIGH)], {})
    snippet = out["per_finding"]["SBP-x; drop table users"]["fix_snippet"]
    assert "drop table" not in snippet and "your_table" in snippet


def test_no_findings_gives_an_honest_summary():
    out = analyze([], {})
    assert "No significant issues" in out["summary"]
    assert "does not prove" in out["summary"]


def test_output_shape_matches_the_dashboard():
    out = analyze([_f("HDR-group")], {})
    assert out["model"] == "rules"
    assert set(out) == {"summary", "top_priorities", "per_finding", "related", "model"}