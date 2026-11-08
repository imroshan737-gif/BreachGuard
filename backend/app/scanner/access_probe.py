import hashlib
from urllib.parse import urlparse

import httpx

from app.core.models import Confidence, Finding, Severity
from app.core.validation import TargetError, validate_target
from app.scanner.api_probe import analyze_json, is_admin_path, sensitive_fields, should_probe

MAX_PROBES = 20


def cookie_header(storage_state: dict | None, host: str) -> str:
    if not storage_state:
        return ""
    parts = []
    for c in storage_state.get("cookies", []):
        domain = c.get("domain", "").lstrip(".")
        if domain and (domain == host or host.endswith("." + domain)):
            parts.append(f"{c['name']}={c['value']}")
    return "; ".join(parts)


def should_flag(path: str, reachable: bool, fields: list[str]) -> list[str] | None:
    """Returns the sensitive field names found, or None if nothing to flag."""
    if not reachable or not is_admin_path(path):
        return None
    return sensitive_fields(fields)


def check_access_control(url: str, discovered: dict, identities: dict) -> list[Finding]:
    """identities: ordered name -> storage_state|None, LOWEST privilege first,
    e.g. {"anonymous": None, "user": {...}}. Only the lowest identity is
    tested against admin-looking paths; higher identities are unused for now."""
    names = list(identities.keys())
    if len(names) < 2:
        return []
    lowest = names[0]

    host = urlparse(url).netloc
    base = f"{urlparse(url).scheme}://{host}"

    paths = set()
    for c in discovered.get("api_calls", []):
        if c.get("same_origin") and c.get("method") == "GET":
            paths.add(urlparse(c["url"]).path)
    paths |= set(discovered.get("endpoints", []))
    candidates = [p for p in paths if p.startswith("/") and should_probe(p)]

    findings: list[Finding] = []
    with httpx.Client(timeout=10, follow_redirects=False) as client:
        for path in candidates[:MAX_PROBES]:
            target = base + path
            try:
                validate_target(target)
            except TargetError:
                continue

            headers = {"Accept": "application/json"}
            cookie = cookie_header(identities[lowest], host)
            if cookie:
                headers["Cookie"] = cookie
            try:
                r = client.get(target, headers=headers)
            except httpx.HTTPError:
                continue

            reachable = r.status_code == 200 and "json" in r.headers.get("content-type", "")
            result = analyze_json(r.text) if reachable else None
            fields = result["fields"] if result else []

            sens = should_flag(path, reachable, fields)
            if sens is None:
                continue

            findings.append(Finding(
                id="ACC-" + hashlib.sha1((path + lowest).encode()).hexdigest()[:8],
                title=f"Admin-style endpoint {path} reachable as '{lowest}'",
                severity=Severity.HIGH,
                confidence=Confidence.LIKELY,
                url=target,
                description=(
                    f"This endpoint looks admin-only by its name, but it also "
                    f"answered a '{lowest}' identity"
                    + (f", returning fields such as {', '.join(sens)}" if sens else "")
                    + ". The page may hide the link, but the server isn't checking the role."
                ),
                evidence=(
                    f"GET {target} using the '{lowest}' identity's cookies "
                    f"returned HTTP 200 JSON."
                ),
                remediation=(
                    "Check the caller's role on the server for this endpoint, "
                    "not only in the page's UI."
                ),
            ))
    return findings