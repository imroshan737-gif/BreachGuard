import httpx
from app.core.models import Finding, Severity, Confidence

SESSION_HINTS = ("session", "sess", "token", "auth", "jwt", "sid")
# Cookies that frameworks make readable by JavaScript on purpose
BY_DESIGN_JS_READABLE = ("xsrf-token", "csrf-token", "csrftoken", "_csrf")


def analyze_set_cookie(raw: str, url: str) -> list[Finding]:
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0]
    lname = name.lower()
    flags = [p.lower() for p in parts[1:]]

    by_design = lname in BY_DESIGN_JS_READABLE
    is_session = (not by_design) and any(h in lname for h in SESSION_HINTS)
    severity = Severity.MEDIUM if is_session else Severity.LOW

    problems = []
    if url.startswith("https") and "secure" not in flags:
        problems.append((
            "Secure",
            "The cookie can be sent over plain HTTP.",
            "Add the Secure attribute.",
            severity,
        ))
    if "httponly" not in flags:
        if by_design:
            problems.append((
                "HttpOnly",
                "This looks like an anti-forgery (CSRF) cookie. Frameworks "
                "make these readable by JavaScript on purpose, so this is "
                "usually expected.",
                "No action needed if this is only a CSRF token cookie. "
                "Make sure your login cookie is HttpOnly.",
                Severity.INFO,
            ))
        else:
            problems.append((
                "HttpOnly",
                "JavaScript (and any XSS payload) can read this cookie.",
                "Add the HttpOnly attribute.",
                severity,
            ))
    if not any(f.startswith("samesite") for f in flags):
        problems.append((
            "SameSite",
            "The cookie may be sent on cross-site requests (CSRF risk).",
            "Add SameSite=Lax or Strict.",
            severity,
        ))

    return [
        Finding(
            id=f"CKE-{name}-{flag.lower()}",
            title=f"Cookie '{name}' missing {flag}",
            severity=sev,
            confidence=Confidence.CONFIRMED,
            url=url,
            description=desc,
            evidence=(
                f"Set-Cookie for '{name}' has no {flag} attribute "
                "(cookie value not recorded)."
            ),
            remediation=fix,
        )
        for flag, desc, fix, sev in problems
    ]


def check_cookies(url: str) -> list[Finding]:
    with httpx.Client(timeout=10, follow_redirects=False) as client:
        resp = client.get(url)

    findings: list[Finding] = []
    for raw in resp.headers.get_list("set-cookie"):
        findings.extend(analyze_set_cookie(raw, url))
    return findings