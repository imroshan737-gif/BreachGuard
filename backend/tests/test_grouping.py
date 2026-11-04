from app.core.models import Confidence, Finding, Severity
from app.scanner.grouping import group_header_findings


def _f(fid, sev):
    return Finding(
        id=fid, title=fid, severity=sev, confidence=Confidence.CONFIRMED,
        url="https://example.com", description="d", evidence="e", remediation="r",
    )


def test_header_findings_become_one_group():
    out = group_header_findings([
        _f("HDR-content-security-policy", Severity.MEDIUM),
        _f("HDR-x-content-type-options", Severity.LOW),
        _f("HDR-referrer-policy", Severity.LOW),
    ])
    assert len(out) == 1
    assert out[0].id == "HDR-group"
    assert out[0].severity == Severity.MEDIUM


def test_non_header_findings_are_kept():
    out = group_header_findings([
        _f("EXP-.env", Severity.CRITICAL),
        _f("HDR-x-content-type-options", Severity.LOW),
        _f("HDR-referrer-policy", Severity.LOW),
    ])
    assert {f.id for f in out} == {"EXP-.env", "HDR-group"}


def test_single_header_finding_is_unchanged():
    one = [_f("HDR-referrer-policy", Severity.LOW)]
    assert group_header_findings(one) == one