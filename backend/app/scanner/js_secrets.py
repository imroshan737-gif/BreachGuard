import base64
import hashlib
import json
import re
from urllib.parse import urljoin, urlparse

import httpx
from app.core.models import Finding, Severity, Confidence

MAX_BUNDLES = 15
MAX_BYTES = 3_000_000

SCRIPT_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
JWT_RE = re.compile(
    r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
)
MAP_RE = re.compile(r"sourceMappingURL=([^\s*]+)")

# (name, regex, severity, confidence, remediation)
PATTERNS = [
    (
        "AWS access key ID",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        Severity.HIGH,
        Confidence.LIKELY,
        "Rotate the key in AWS IAM and move AWS calls to a backend.",
    ),
    (
        "Google API key",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        Severity.LOW,
        Confidence.POSSIBLE,
        (
            "Often public by design (Firebase/Maps). Restrict it by "
            "HTTP referrer and API in Google Cloud Console."
        ),
    ),
    (
        "Stripe live secret key",
        re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
        Severity.CRITICAL,
        Confidence.LIKELY,
        (
            "Roll the key in the Stripe dashboard immediately "
            "and keep it server-side only."
        ),
    ),
    (
        "OpenAI API key",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b"),
        Severity.CRITICAL,
        Confidence.LIKELY,
        (
            "Revoke the key, create a new one, and call the API "
            "from a backend only."
        ),
    ),
    (
        "GitHub token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        Severity.CRITICAL,
        Confidence.LIKELY,
        "Revoke the token in GitHub settings and never ship it to the browser.",
    ),
    (
        "Slack token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        Severity.HIGH,
        Confidence.LIKELY,
        "Revoke the token in Slack and keep it server-side.",
    ),
    (
        "Private key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        Severity.CRITICAL,
        Confidence.CONFIRMED,
        "Remove the key from the frontend and generate a new key pair.",
    ),
]


def _redact(value: str) -> str:
    return f"{value[:4]}…{value[-2:]}"


def _jwt_payload(token: str) -> dict:
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part))
    except Exception:
        return {}


def _fid(prefix: str, source: str, value: str) -> str:
    digest = hashlib.sha1((source + value).encode()).hexdigest()[:8]
    return f"{prefix}-{digest}"


def _scan_text(text: str, source_url: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()

    # Generic secret patterns
    for name, rx, severity, confidence, fix in PATTERNS:
        for m in rx.finditer(text):
            val = m.group(0)
            if val in seen:
                continue
            seen.add(val)
            findings.append(
                Finding(
                    id=_fid("JS-SECRET", source_url, val),
                    title=f"{name} exposed in frontend code",
                    severity=severity,
                    confidence=confidence,
                    url=source_url,
                    description=(
                        "Anyone who opens the site can read this value "
                        "from the JavaScript."
                    ),
                    evidence=(
                        f"Pattern for '{name}' matched in {source_url}. "
                        f"Value (redacted): {_redact(val)}. "
                        "Not verified as active."
                    ),
                    remediation=fix,
                )
            )

    # Supabase JWTs (anon vs service_role)
    for m in JWT_RE.finditer(text):
        token = m.group(0)
        if token in seen:
            continue
        seen.add(token)

        payload = _jwt_payload(token)
        if payload.get("iss") != "supabase":
            continue

        role = payload.get("role")

        if role == "service_role":
            findings.append(
                Finding(
                    id=_fid("JS-SUPABASE-SERVICE", source_url, token),
                    title="Supabase service_role key exposed in frontend",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    url=source_url,
                    description=(
                        "The service_role key bypasses Row Level Security. "
                        "Anyone can read and write the entire database."
                    ),
                    evidence=(
                        "A JWT with role=service_role and iss=supabase "
                        f"was found in {source_url} "
                        f"(redacted: {_redact(token)})."
                    ),
                    remediation=(
                        "Rotate the JWT secret in Supabase now, use only "
                        "the anon key in the frontend, and keep "
                        "service_role server-side."
                    ),
                )
            )
        elif role == "anon":
            findings.append(
                Finding(
                    id=_fid("JS-SUPABASE-ANON", source_url, token),
                    title="Supabase project detected (anon key in frontend)",
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    url=source_url,
                    description=(
                        "The anon key is public by design, but it is only "
                        "safe if Row Level Security (RLS) is enabled on "
                        "every table."
                    ),
                    evidence=(
                        "A JWT with role=anon and iss=supabase "
                        f"was found in {source_url} "
                        f"(redacted: {_redact(token)})."
                    ),
                    remediation=(
                        "Enable RLS on all tables and write policies. "
                        "Verify with the Supabase Security Advisor."
                    ),
                )
            )

    return findings


def _check_source_map(
    client: httpx.Client, bundle_url: str, text: str, host: str
) -> list[Finding]:
    m = MAP_RE.search(text[-500:])
    if not m:
        return []

    map_url = urljoin(bundle_url, m.group(1))
    if urlparse(map_url).netloc != host:
        return []

    try:
        r = client.get(map_url)
    except httpx.HTTPError:
        return []

    body = r.text[:20000].lstrip()
    if r.status_code != 200 or not body.startswith("{") or '"sources"' not in body:
        return []

    return [
        Finding(
            id=_fid("JS-SOURCEMAP", map_url, ""),
            title="Source map publicly accessible",
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            url=map_url,
            description=(
                "Source maps expose your original source code, comments "
                "and file structure, which helps attackers find bugs "
                "and secrets."
            ),
            evidence=(
                f"GET {map_url} returned HTTP 200 with a valid source map "
                "(content not stored)."
            ),
            remediation=(
                "Disable production source maps (e.g. build.sourcemap: "
                "false in Vite) or block .map files."
            ),
        )
    ]


def check_js_secrets(url: str) -> list[Finding]:
    findings: list[Finding] = []
    host = urlparse(url).netloc

    with httpx.Client(timeout=10, follow_redirects=False) as client:
        page = client.get(url)
        findings += _scan_text(page.text[:MAX_BYTES], url)

        # Same-origin scripts only, so the scan stays in scope
        bundles: list[str] = []
        for src in SCRIPT_RE.findall(page.text):
            full = urljoin(url, src)
            if urlparse(full).netloc == host and full not in bundles:
                bundles.append(full)

        for b in bundles[:MAX_BUNDLES]:
            try:
                r = client.get(b)
            except httpx.HTTPError:
                continue
            if r.status_code != 200:
                continue
            text = r.text[:MAX_BYTES]
            findings += _scan_text(text, b)
            findings += _check_source_map(client, b, text, host)

    return findings