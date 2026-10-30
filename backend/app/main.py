from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

from app.core.validation import validate_target, TargetError
from app.scanner.headers import check_security_headers
from app.scanner.cookies import check_cookies
from app.scanner.exposed_files import check_exposed_files
from app.scanner.js_secrets import check_js_secrets

app = FastAPI(title="BreachGuard")

CHECKS = [
    ("security headers", check_security_headers),
    ("cookies", check_cookies),
    ("exposed files", check_exposed_files),
    ("JS secrets and source maps", check_js_secrets),
    ("Supabase RLS", check_supabase_rls),
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class ScanRequest(BaseModel):
    url: str
    authorized: bool


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/docs")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scan")
def scan(req: ScanRequest):
    if not req.authorized:
        raise HTTPException(400, "You must confirm you are authorized to test this site")
    try:
        url = validate_target(req.url)
    except TargetError as e:
        raise HTTPException(400, str(e))

    findings, limitations = [], []
    for name, check in CHECKS:
        try:
            findings.extend(check(url))
        except Exception as e:
            limitations.append(f"{name} check failed: {type(e).__name__}")

    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity.value])
    return {
        "target": url,
        "total": len(findings),
        "findings": [f.model_dump() for f in findings],
        "limitations": limitations,
    }