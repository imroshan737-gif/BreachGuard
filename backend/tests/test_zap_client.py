from app.scanner.zap_client import alerts_to_findings

URL = "https://example.com"


def _alert(**kw):
    base = {
        "pluginId": "40012",
        "alert": "Cross Site Scripting (Reflected)",
        "risk": "High",
        "confidence": "Medium",
        "url": "https://example.com/search?q=1",
        "param": "q",
        "description": "<p>User input appears unescaped.</p>",
        "solution": "<p>Encode all output.</p>",
        "evidence": "SECRET-SNIPPET",
        "cweid": "79",
    }
    base.update(kw)
    return base


def test_same_issue_is_grouped_into_one_finding():
    out = alerts_to_findings(
        [_alert(), _alert(url="https://example.com/other?q=2")], URL
    )
    assert len(out) == 1
    assert "2 URL(s)" in out[0].evidence


def test_risk_and_confidence_mapping():
    f = alerts_to_findings([_alert()], URL)[0]
    assert f.severity.value == "high"
    assert f.confidence.value == "possible"


def test_duplicates_of_our_own_checks_and_false_positives_are_dropped():
    out = alerts_to_findings(
        [_alert(pluginId="10038"), _alert(pluginId="1", confidence="False Positive")],
        URL,
    )
    assert out == []


def test_html_is_stripped_and_raw_evidence_never_stored():
    f = alerts_to_findings([_alert()], URL)[0]
    assert "<p>" not in f.description
    assert "SECRET-SNIPPET" not in f.evidence