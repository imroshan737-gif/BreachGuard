import httpx
from app.core.models import Finding, Severity, Confidence

HEADER_RULES = {
    "content-security-policy": (
        "Missing Content-Security-Policy", Severity.MEDIUM,
        "CSP limits which scripts can run, reducing the impact of XSS.",
        "Add a Content-Security-Policy header, e.g. default-src 'self'.",
    ),
    "strict-transport-security": (
        "Missing Strict-Transport-Security (HSTS)", Severity.MEDIUM,
        "Without HSTS, browsers may connect over insecure HTTP.",
        "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ),
    "x-content-type-options": (
        "Missing X-Content-Type-Options", Severity.LOW,
        "Browsers may MIME-sniff responses into executable types.",
        "Add: X-Content-Type-Options: nosniff",
    ),
    "referrer-policy": (
        "Missing Referrer-Policy", Severity.LOW,
        "Full URLs may leak to other sites through the Referer header.",
        "Add: Referrer-Policy: strict-origin-when-cross-origin",
    ),
    "x-frame-options": (
        "Missing clickjacking protection", Severity.LOW,
        "The site can be embedded in a hostile iframe.",
        "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
    ),
}


def check_security_headers(url: str) -> list[Finding]:
    with httpx.Client(timeout=10, follow_redirects=False) as client:
        resp = client.get(url)

    headers = {k.lower(): v for k, v in resp.headers.items()}
    findings = []

    for key, (title, severity, desc, fix) in HEADER_RULES.items():
        if key in headers:
            continue
        if key == "strict-transport-security" and not url.startswith("https"):
            continue
        if key == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""):
            continue
        findings.append(Finding(
            id=f"HDR-{key}",
            title=title,
            severity=severity,
            confidence=Confidence.CONFIRMED,
            url=url,
            description=desc,
            evidence=f"GET {url} returned HTTP {resp.status_code} without the '{key}' header.",
            remediation=fix,
        ))
    return findings