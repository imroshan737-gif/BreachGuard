
import hashlib
import json
import re
from urllib.parse import urlparse

import httpx

from app.core.models import Confidence, Finding, Severity
from app.core.validation import TargetError, validate_target

MAX_PROBES = 20
MAX_RESPONSE_BYTES = 2_000_000

SKIP_WORDS = (
    "logout", "signout", "sign-out", "delete", "remove",
    "destroy", "unsubscribe", "reset",
)

ADMIN_WORDS = ("admin", "internal", "superuser", "staff", "manage")

SENSITIVE_FIELDS = (
    "email", "password", "passwd", "token", "secret", "phone",
    "mobile", "address", "ssn", "api_key", "apikey", "salary", "dob",
)

SUPABASE_REST_RE = re.compile(
    r"^https://[a-z0-9]{20}\.supabase\.co/rest/v1/([A-Za-z_][A-Za-z0-9_]{0,62})$"
)


def should_probe(path: str) -> bool:
    p = path.lower()
    return ".." not in p and not any(w in p for w in SKIP_WORDS)


def is_admin_path(path: str) -> bool:
    p = path.lower()
    return any(w in p for w in ADMIN_WORDS)


def sensitive_fields(fields: list[str]) -> list[str]:
    return [
        f for f in fields
        if any(w in f.lower() for w in SENSITIVE_FIELDS)
    ]


def analyze_json(text: str) -> dict | None:
    """Returns item count and field names only. Values are never kept."""
    try:
        data = json.loads(text)
    except ValueError:
        return None

    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        lists = [v for v in data.values() if isinstance(v, list)]
        items = lists[0] if lists else [data]
    else:
        return None

    if not items:
        return None

    first = next(
        (item for item in items if isinstance(item, dict)),
        None
    )

    fields = sorted(first.keys())[:30] if first else []

    return {"count": len(items), "fields": fields}


def classify(path: str, fields: list[str]):
    admin = is_admin_path(path)
    sens = sensitive_fields(fields)

    if admin and sens:
        return Severity.HIGH, Confidence.LIKELY, sens

    if admin:
        return Severity.MEDIUM, Confidence.LIKELY, sens

    if sens:
        return Severity.MEDIUM, Confidence.POSSIBLE, sens

    return None


def supabase_tables_from_calls(api_calls: list[dict]) -> set[str]:
    out = set()

    for call in api_calls:
        match = SUPABASE_REST_RE.match(call.get("url", ""))

        if match:
            out.add(match.group(1))

    return out


def probe_api_endpoints(url: str, discovered: dict) -> list[Finding]:
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"

    paths = [
        urlparse(call["url"]).path
        for call in discovered.get("api_calls", [])
        if call.get("same_origin") and call.get("method") == "GET"
    ]

    paths += discovered.get("endpoints", [])

    unique = [
        path for path in dict.fromkeys(paths)
        if path.startswith("/") and should_probe(path)
    ]

    findings: list[Finding] = []

    with httpx.Client(timeout=10, follow_redirects=False) as client:
        for path in unique[:MAX_PROBES]:
            target = base + path

            try:
                validate_target(target)

                response = client.get(
                    target,
                    headers={"Accept": "application/json"}
                )

            except (TargetError, httpx.HTTPError):
                continue

            if response.status_code != 200:
                continue

            if "json" not in response.headers.get("content-type", ""):
                continue

            if len(response.content) > MAX_RESPONSE_BYTES:
                continue

            result = analyze_json(response.text)

            if not result:
                continue

            verdict = classify(path, result["fields"])

            if not verdict:
                continue

            severity, confidence, sens = verdict

            shown = ", ".join(result["fields"][:10])

            findings.append(
                Finding(
                    id="API-" + hashlib.sha1(
                        path.encode()
                    ).hexdigest()[:8],

                    title=f"API endpoint {path} returns data without login",

                    severity=severity,
                    confidence=confidence,
                    url=target,

                    description=(
                        "Anyone can read this endpoint without logging in"
                        + (
                            f", and it returns fields such as {', '.join(sens)}"
                            if sens else ""
                        )
                        + ". If this data is meant to be public, this is fine. "
                        "If not, the server is not checking who is asking."
                    ),

                    evidence=(
                        f"GET {target} with no cookies or login returned HTTP 200 "
                        f"JSON with {result['count']} item(s). Field names seen: "
                        f"{shown}. No values were stored."
                    ),

                    remediation=(
                        "Require a valid session on the server for this endpoint, "
                        "check the user's role before returning data, and return "
                        "only the fields the caller needs."
                    ),
                )
            )

    return findings
