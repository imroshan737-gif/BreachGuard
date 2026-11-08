from urllib.parse import urlparse

from app.scanner.access_probe import check_access_control
from app.scanner.api_probe import probe_api_endpoints, supabase_tables_from_calls
from app.scanner.baas import check_supabase_rls
from app.scanner.browser_crawler import browser_crawl, merge_discovery
from app.scanner.cookies import check_cookies
from app.scanner.cors import check_cors
from app.scanner.crawler import crawl
from app.scanner.exposed_files import check_exposed_files
from app.scanner.firebase import check_firebase_rtdb
from app.scanner.grouping import group_header_findings
from app.scanner.headers import check_security_headers
from app.scanner.js_secrets import check_js_secrets
from app.scanner.stack import detect_stack, stack_findings
from app.scanner.zap_client import alerts_to_findings, run_zap

CHECKS = [
    ("security headers", check_security_headers),
    ("cookies", check_cookies),
    ("exposed files", check_exposed_files),
    ("JS secrets and source maps", check_js_secrets),
    ("CORS", check_cors),
    ("Firebase database", check_firebase_rtdb),
]
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def run_checks(url: str, active: bool = False, identities: dict | None = None):
    findings, limitations = [], []
    discovered = {
        "pages": [], "forms": [], "endpoints": [],
        "scripts": [], "api_calls": [], "stack": [],
    }
    identities = identities or {"anonymous": None}

    try:
        discovered = crawl(url)
        discovered.setdefault("api_calls", [])
    except Exception as e:
        limitations.append(f"crawler failed: {type(e).__name__}")

    try:
        discovered = merge_discovery(discovered, browser_crawl(url))
    except Exception as e:
        limitations.append(
            f"Browser crawl unavailable ({type(e).__name__}), so pages "
            "rendered by JavaScript were not mapped."
        )

    if len(discovered["pages"]) <= 1:
        limitations.append(
            "Only 1 page was discovered, so deeper pages were not mapped."
        )

    for name, check in CHECKS:
        try:
            findings.extend(check(url))
        except Exception as e:
            limitations.append(f"{name} check failed: {type(e).__name__}")

    calls = discovered.get("api_calls", [])
    follow_ups = [
        (
            "Supabase RLS",
            lambda: check_supabase_rls(url, supabase_tables_from_calls(calls)),
        ),
        ("API endpoints", lambda: probe_api_endpoints(url, discovered)),
    ]
    if len(identities) > 1:
        follow_ups.append(
            ("access control", lambda: check_access_control(url, discovered, identities))
        )
    for name, check in follow_ups:
        try:
            findings.extend(check())
        except Exception as e:
            limitations.append(f"{name} check failed: {type(e).__name__}")

    try:
        stack = detect_stack(url)
        discovered["stack"] = stack
        findings.extend(stack_findings(stack, url))
    except Exception as e:
        limitations.append(f"stack detection failed: {type(e).__name__}")

    if urlparse(url).hostname in LOCAL_HOSTS:
        limitations.append(
            "OWASP ZAP was skipped because it cannot reach local addresses "
            "from its container."
        )
    else:
        try:
            alerts, notes = run_zap(url, active)
            findings.extend(alerts_to_findings(alerts, url))
            limitations.extend(notes)
        except Exception as e:
            limitations.append(
                f"OWASP ZAP unavailable ({type(e).__name__}). "
                "Is the zap container running?"
            )

    findings = group_header_findings(findings)
    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity.value])
    return findings, limitations, discovered