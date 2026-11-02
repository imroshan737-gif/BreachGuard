import json
import re

import httpx

from app.core.models import Finding, Severity, Confidence
from app.scanner.baas import _gather_js

FIREBASE_DB_RE = re.compile(
    r"https://([a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*"
    r"\.(?:firebaseio\.com|firebasedatabase\.app))(?![A-Za-z0-9.\-])"
)
MAX_DBS = 3


def extract_firebase_hosts(text: str) -> set[str]:
    return set(FIREBASE_DB_RE.findall(text))


def classify_firebase(status: int, body: str) -> tuple[bool, int]:
    """Returns (publicly_readable, number_of_top_level_keys)."""
    if status != 200:
        return False, 0
    try:
        data = json.loads(body)
    except ValueError:
        return False, 0
    if isinstance(data, dict):
        return True, len(data)
    if data is None:
        return True, 0
    return False, 0


def check_firebase_rtdb(url: str) -> list[Finding]:
    findings: list[Finding] = []

    with httpx.Client(timeout=10, follow_redirects=False) as client:
        hosts: set[str] = set()
        for text in _gather_js(url, client):
            hosts |= extract_firebase_hosts(text)

        for host in sorted(hosts)[:MAX_DBS]:
            try:
                r = client.get(f"https://{host}/.json", params={"shallow": "true"})
            except httpx.HTTPError:
                continue

            is_open, keys = classify_firebase(r.status_code, r.text)
            if not is_open:
                continue

            findings.append(Finding(
                id=f"FBP-{host}",
                title="Firebase database readable without login",
                severity=Severity.HIGH if keys > 0 else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                url=f"https://{host}/",
                description=(
                    "The database rules allow anyone on the internet to "
                    "read this Firebase Realtime Database without logging in."
                ),
                evidence=(
                    f"GET https://{host}/.json?shallow=true returned HTTP 200 "
                    f"with {keys} top-level keys. Only key names were "
                    "requested; no data values were read and nothing was written."
                ),
                remediation=(
                    "Change the database rules from public (read: true) to "
                    "require authentication, e.g. "
                    '".read": "auth != null", and restrict access per user.'
                ),
            ))
    return findings