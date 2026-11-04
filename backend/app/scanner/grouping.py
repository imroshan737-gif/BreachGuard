from app.core.models import Confidence, Finding

RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

VALUES = {
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "x-frame-options": "DENY",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
}


def group_header_findings(findings: list[Finding]) -> list[Finding]:
    headers = [f for f in findings if f.id.startswith("HDR-")]
    if len(headers) < 2:
        return findings

    others = [f for f in findings if not f.id.startswith("HDR-")]
    names = [f.id[4:] for f in headers]
    worst = min(headers, key=lambda f: RANK[f.severity.value]).severity
    url = headers[0].url

    lines = [f"{n}: {VALUES[n]}" for n in names if n in VALUES]
    fix = "Add these response headers in your hosting config (on Vercel, a headers block in vercel.json): "
    fix += "; ".join(lines) + "."
    if "content-security-policy" in names:
        fix += (
            " Content-Security-Policy needs tuning per app, so start with "
            "Content-Security-Policy-Report-Only and tighten it from there."
        )

    grouped = Finding(
        id="HDR-group",
        title=f"Missing security headers ({len(headers)})",
        severity=worst,
        confidence=Confidence.CONFIRMED,
        url=url,
        description=(
            "The site does not send these browser security headers: "
            + ", ".join(names)
            + ". Each one blocks a common type of attack."
        ),
        evidence=f"GET {url} returned a response without: " + ", ".join(names) + ".",
        remediation=fix,
    )
    return others + [grouped]