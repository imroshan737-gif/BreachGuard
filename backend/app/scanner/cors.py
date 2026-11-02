import httpx
from app.core.models import Finding, Severity, Confidence

EVIL_ORIGIN = "https://evil.example"


def analyze_cors(url: str, acao: str | None, acac: str | None) -> list[Finding]:
    if not acao:
        return []

    creds = (acac or "").strip().lower() == "true"
    reflected = acao.strip() == EVIL_ORIGIN

    if reflected and creds:
        return [Finding(
            id="CORS-reflect-creds",
            title="CORS lets any website read logged-in responses",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            url=url,
            description=(
                "The server trusts any website and also allows cookies. A "
                "malicious page could read private data of a visitor who "
                "is logged in to this site."
            ),
            evidence=(
                f"A request with Origin: {EVIL_ORIGIN} received "
                f"Access-Control-Allow-Origin: {EVIL_ORIGIN} and "
                "Access-Control-Allow-Credentials: true."
            ),
            remediation=(
                "Allow only an explicit list of trusted origins. Never "
                "reflect the Origin header back when credentials are allowed."
            ),
        )]

    if reflected:
        return [Finding(
            id="CORS-reflect",
            title="CORS reflects any website origin",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            url=url,
            description=(
                "The server accepts any website as an allowed origin. "
                "Without cookies the risk is limited to public data, but "
                "it becomes serious if credentials are ever enabled."
            ),
            evidence=(
                f"A request with Origin: {EVIL_ORIGIN} received "
                f"Access-Control-Allow-Origin: {EVIL_ORIGIN}."
            ),
            remediation="Replace the reflected origin with a fixed allow-list.",
        )]

    return []


def check_cors(url: str) -> list[Finding]:
    with httpx.Client(timeout=10, follow_redirects=False) as client:
        r = client.get(url, headers={"Origin": EVIL_ORIGIN})
    return analyze_cors(
        url,
        r.headers.get("access-control-allow-origin"),
        r.headers.get("access-control-allow-credentials"),
    )