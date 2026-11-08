import re
from urllib.parse import urljoin, urlparse

import httpx
from app.core.models import Finding, Severity, Confidence
from app.scanner.js_secrets import (
    JWT_RE,
    MAX_BUNDLES,
    MAX_BYTES,
    SCRIPT_RE,
    _jwt_payload,
)

# Only *.supabase.co is ever contacted (prevents SSRF via hostile JS)
SUPABASE_URL_RE = re.compile(r"https://([a-z0-9]{20})\.supabase\.co")
TABLE_RE = re.compile(r"\.from\(\s*[\"']([A-Za-z_][A-Za-z0-9_]{0,62})[\"']\s*\)")
MAX_TABLES = 20


def extract_supabase_info(text: str) -> dict:
    refs = set(SUPABASE_URL_RE.findall(text))
    tables = set(TABLE_RE.findall(text))
    anon_keys = set()
    for m in JWT_RE.finditer(text):
        payload = _jwt_payload(m.group(0))
        if payload.get("iss") == "supabase" and payload.get("role") == "anon":
            anon_keys.add(m.group(0))
    return {"refs": refs, "anon_keys": anon_keys, "tables": tables}


def _gather_js(url: str, client: httpx.Client) -> list[str]:
    page = client.get(url)
    texts = [page.text[:MAX_BYTES]]
    host = urlparse(url).netloc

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
        if r.status_code == 200:
            texts.append(r.text[:MAX_BYTES])
    return texts


def check_supabase_rls(url: str, extra_tables: set[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []

    with httpx.Client(timeout=10, follow_redirects=False) as client:
        info = extract_supabase_info("\n".join(_gather_js(url, client)))
        info["tables"] |= set(extra_tables or set())
        if not (info["refs"] and info["anon_keys"] and info["tables"]):
            return findings

        ref = sorted(info["refs"])[0]
        key = sorted(info["anon_keys"])[0]
        base = f"https://{ref}.supabase.co/rest/v1"
        headers = {
            "apikey": key,
            "Authorization": f"Bearer {key}",
            "Prefer": "count=exact",
        }

        for table in sorted(info["tables"])[:MAX_TABLES]:
            try:
                r = client.get(
                    f"{base}/{table}",
                    params={"select": "*", "limit": "0"},
                    headers=headers,
                )
            except httpx.HTTPError:
                continue
            if r.status_code != 200:
                continue

            total = r.headers.get("content-range", "").split("/")[-1]
            if not total.isdigit() or int(total) == 0:
                continue

            findings.append(
                Finding(
                    id=f"SBP-{table}",
                    title=f"Supabase table '{table}' readable without login",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    url=f"{base}/{table}",
                    description=(
                        "Anyone with the public anon key can read rows from "
                        "this table. If the table holds private data, Row "
                        "Level Security is missing or too permissive. If it "
                        "is meant to be public, this is expected."
                    ),
                    evidence=(
                        f"GET {base}/{table}?select=*&limit=0 with the "
                        f"public anon key returned HTTP 200 and reported "
                        f"{total} rows. No row data was retrieved."
                    ),
                    remediation=(
                        "Enable RLS on the table and add policies that "
                        "limit reads, e.g. USING (auth.uid() = user_id). "
                        "Check the Supabase Security Advisor."
                    ),
                )
            )
    return findings