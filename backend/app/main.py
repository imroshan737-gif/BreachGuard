from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from app.core.validation import validate_target, TargetError
from app.scanner.headers import check_security_headers

app = FastAPI(title="BreachGuard")


class ScanRequest(BaseModel):
    url: str
    authorized: bool  # user confirms they own / may test this site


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

    findings = check_security_headers(url)
    return {"target": url, "total": len(findings), "findings": [f.model_dump() for f in findings]}