import re

import httpx

from app.core.models import Confidence, Finding, Severity
from app.scanner.baas import _gather_js

VITE_RE = re.compile(r'src="/assets/index-[A-Za-z0-9_\-]+\.js"')

CHECKLISTS = {
    "Supabase": [
        "Row Level Security is enabled on every table",
        "No table is readable or writable by the public anon role unless it is meant to be public",
        "The service_role key is never used in frontend code",
        "Storage buckets that hold private files are set to private",
    ],
    "Firebase": [
        "Database and Firestore rules require sign-in instead of allowing public reads",
        "Storage rules are limited per user",
        "API key restrictions are set in Google Cloud Console",
    ],
    "Lovable": [
        "Admin and role checks happen on the backend (database policies or server functions), not only in the page",
        "Secrets are stored as server-side secrets, not written in code",
        "The AI-generated database policies have been reviewed, since they are often too open",
    ],
    "Next.js": [
        "Server-only secrets do not start with NEXT_PUBLIC_",
        "API routes check the user's session and role before returning data",
    ],
    "Vite": [
        "Variables starting with VITE_ are public, so no secrets are stored in them",
        "Production source maps are disabled",
    ],
}


def detect_from(html: str, js: str, headers: dict) -> list[str]:
    h = {k.lower(): str(v).lower() for k, v in headers.items()}
    low = html.lower()
    text = html + "\n" + js
    stack = []

    if "lovable.dev" in low or "lovable_dev" in low or "gpt-engineer" in low:
        stack.append("Lovable")
    if ".supabase.co" in text:
        stack.append("Supabase")
    if any(d in text for d in (
        "firebaseio.com", "firebaseapp.com",
        "firebasedatabase.app", "firebasestorage.googleapis.com",
    )):
        stack.append("Firebase")
    if "/_next/" in html or "__NEXT_DATA__" in html:
        stack.append("Next.js")
    if VITE_RE.search(html) or "/@vite/client" in html:
        stack.append("Vite")
    if h.get("server") == "vercel" or "x-vercel-id" in h:
        stack.append("Vercel")
    if h.get("server") == "netlify" or "x-nf-request-id" in h:
        stack.append("Netlify")
    return stack


def checklist_items(stack: list[str]) -> list[str]:
    items: list[str] = []
    for s in stack:
        items.extend(CHECKLISTS.get(s, []))
    return items


def stack_findings(stack: list[str], url: str) -> list[Finding]:
    items = checklist_items(stack)
    if not items:
        return []
    names = ", ".join(s for s in stack if s in CHECKLISTS)
    return [
        Finding(
            id="STK-checklist",
            title=f"Security checklist for your stack ({names})",
            severity=Severity.INFO,
            confidence=Confidence.POSSIBLE,
            url=url,
            description=(
                "A scan from outside cannot see your backend rules. Apps on this "
                "stack commonly go wrong in the places below, so please verify "
                "each one yourself."
            ),
            evidence=(
                "Detected from the page, its scripts and response headers: "
                + ", ".join(stack) + "."
            ),
            remediation="Verify that: " + "; ".join(items) + ".",
        )
    ]


def detect_stack(url: str) -> list[str]:
    with httpx.Client(timeout=10, follow_redirects=False) as client:
        page = client.get(url)
        js = "\n".join(_gather_js(url, client)[1:])
    return detect_from(page.text[:1_000_000], js, dict(page.headers))