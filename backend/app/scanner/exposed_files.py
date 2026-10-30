import re
from urllib.parse import urljoin

import httpx
from app.core.models import Finding, Severity, Confidence

# (path, title, severity, content_validator, remediation)
CHECKS = [
    ("/.env", "Exposed .env file", Severity.CRITICAL,
     lambda t: re.search(r"^[A-Z][A-Z0-9_]*\s*=", t, re.M) is not None,
     "Remove the file from the web root, rotate every secret in it, and keep .env in .gitignore."),
    ("/.env.local", "Exposed .env.local file", Severity.CRITICAL,
     lambda t: re.search(r"^[A-Z][A-Z0-9_]*\s*=", t, re.M) is not None,
     "Remove the file from the web root and rotate every secret in it."),
    ("/.env.production", "Exposed .env.production file", Severity.CRITICAL,
     lambda t: re.search(r"^[A-Z][A-Z0-9_]*\s*=", t, re.M) is not None,
     "Remove the file from the web root and rotate every secret in it."),
    ("/.git/HEAD", "Exposed .git directory", Severity.HIGH,
     lambda t: t.strip().startswith("ref:"),
     "Block access to /.git and never deploy the .git folder. Rotate any secrets ever committed."),
    ("/.git/config", "Exposed .git config", Severity.HIGH,
     lambda t: "[core]" in t,
     "Block access to /.git and never deploy the .git folder."),
    ("/backup.sql", "Exposed database backup", Severity.CRITICAL,
     lambda t: "CREATE TABLE" in t.upper() or "INSERT INTO" in t.upper(),
     "Delete the backup from the web root and rotate database credentials."),
]


def check_exposed_files(url: str) -> list[Finding]:
    findings = []
    with httpx.Client(timeout=10, follow_redirects=False) as client:
        for path, title, severity, validator, fix in CHECKS:
            target = urljoin(url, path)
            try:
                resp = client.get(target)
            except httpx.HTTPError:
                continue
            if resp.status_code != 200:
                continue
            if "text/html" in resp.headers.get("content-type", ""):
                continue  # SPA fallback page, not the real file
            if not validator(resp.text[:5000]):
                continue
            findings.append(Finding(
                id=f"EXP-{path.strip('/').replace('/', '-')}",
                title=title,
                severity=severity,
                confidence=Confidence.CONFIRMED,
                url=target,
                description="A sensitive file is publicly downloadable.",
                evidence=f"GET {target} returned HTTP 200 with content matching the expected file format (content not stored).",
                remediation=fix,
            ))
    return findings