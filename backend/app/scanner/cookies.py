import httpx
from app.core.models import Finding, Severity, Confidence

SESSION_HINTS = ("session", "sess", "token", "auth", "jwt", "sid")


def check_cookies(url: str) -> list[Finding]:
    with httpx.Client(timeout=10, follow_redirects=False) as client:
        resp = client.get(url)

    findings = []
    for raw in resp.headers.get_list("set-cookie"):
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0]
        flags = [p.lower() for p in parts[1:]]
        is_session = any(h in name.lower() for h in SESSION_HINTS)
        severity = Severity.MEDIUM if is_session else Severity.LOW

        problems = []
        if url.startswith("https") and "secure" not in flags:
            problems.append(("Secure", "The cookie can be sent over plain HTTP.",
                             "Add the Secure attribute."))
        if "httponly" not in flags:
            problems.append(("HttpOnly", "JavaScript (and any XSS payload) can read this cookie.",
                             "Add the HttpOnly attribute."))
        if not any(f.startswith("samesite") for f in flags):
            problems.append(("SameSite", "The cookie may be sent on cross-site requests (CSRF risk).",
                             "Add SameSite=Lax or Strict."))

        for flag, desc, fix in problems:
            findings.append(Finding(
                id=f"CKE-{name}-{flag.lower()}",
                title=f"Cookie '{name}' missing {flag}",
                severity=severity,
                confidence=Confidence.CONFIRMED,
                url=url,
                description=desc,
                evidence=f"Set-Cookie for '{name}' has no {flag} attribute (cookie value not recorded).",
                remediation=fix,
            ))
    return findings