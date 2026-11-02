from app.scanner.baas import check_supabase_rls
from app.scanner.cookies import check_cookies
from app.scanner.crawler import crawl
from app.scanner.exposed_files import check_exposed_files
from app.scanner.headers import check_security_headers
from app.scanner.js_secrets import check_js_secrets
from app.scanner.cors import check_cors
from app.scanner.firebase import check_firebase_rtdb

CHECKS = [
    ("security headers", check_security_headers),
    ("cookies", check_cookies),
    ("exposed files", check_exposed_files),
    ("JS secrets and source maps", check_js_secrets),
    ("Supabase RLS", check_supabase_rls),
]
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def run_checks(url: str):
    findings, limitations = [], []
    discovered = {"pages": [], "forms": [], "endpoints": [], "scripts": []}

    try:
        discovered = crawl(url)
        if len(discovered["pages"]) <= 1:
            limitations.append(
                "Only 1 page was discovered. Links created by JavaScript "
                "cannot be followed yet, so deeper pages were not mapped."
            )
    except Exception as e:
        limitations.append(f"crawler failed: {type(e).__name__}")

    for name, check in CHECKS:
        try:
            findings.extend(check(url))
        except Exception as e:
            limitations.append(f"{name} check failed: {type(e).__name__}")

    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity.value])
    return findings, limitations, discovered