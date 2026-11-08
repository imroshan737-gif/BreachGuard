import uuid
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.validation import TargetError, validate_target
from app.db.database import Base, engine, get_db
from app.db.tables import FindingRow, ScanRow
from app.scanner.runner import SEVERITY_ORDER
from app.workers.tasks import run_scan


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(engine)
    yield


app = FastAPI(title="BreachGuard", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class ScanRequest(BaseModel):
    url: str
    authorized: bool
    active: bool = False
    login_url: str | None = None
    user_email: str | None = None
    user_password: str | None = None
    admin_email: str | None = None
    admin_password: str | None = None


def _finding_dict(f: FindingRow) -> dict:
    return {
        "id": f.finding_id,
        "title": f.title,
        "severity": f.severity,
        "confidence": f.confidence,
        "url": f.url,
        "description": f.description,
        "evidence": f.evidence,
        "remediation": f.remediation,
    }


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/docs")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scan")
def start_scan(req: ScanRequest, db: Session = Depends(get_db)):
    if not req.authorized:
        raise HTTPException(400, "You must confirm you are authorized to test this site")
    try:
        url = validate_target(req.url)
    except TargetError as e:
        raise HTTPException(400, str(e))

    auth = None
    if req.login_url and req.user_email and req.user_password:
        try:
            validate_target(req.login_url)
        except TargetError as e:
            raise HTTPException(400, f"Login URL: {e}")
        auth = {
            "login_url": req.login_url,
            "user_email": req.user_email,
            "user_password": req.user_password,
            "admin_email": req.admin_email,
            "admin_password": req.admin_password,
        }

    scan_id = str(uuid.uuid4())
    db.add(ScanRow(id=scan_id, target=url, status="queued", total=0, limitations=[]))
    db.commit()

    try:
        run_scan.delay(scan_id, req.active, auth)
    except Exception:
        scan = db.get(ScanRow, scan_id)
        scan.status = "failed"
        scan.limitations = ["Could not queue the scan (is Redis running?)"]
        db.commit()
        raise HTTPException(503, "Could not queue the scan. Is Redis running?")

    return {"scan_id": scan_id, "status": "queued"}


@app.get("/scans")
def list_scans(db: Session = Depends(get_db)):
    rows = db.scalars(select(ScanRow).order_by(ScanRow.created_at.desc()).limit(50)).all()
    return [
        {
            "scan_id": r.id,
            "target": r.target,
            "status": r.status,
            "created_at": r.created_at,
            "total": r.total,
        }
        for r in rows
    ]


@app.get("/scan/{scan_id}")
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    row = db.get(ScanRow, scan_id)
    if not row:
        raise HTTPException(404, "Scan not found")
    findings = sorted(row.findings, key=lambda f: SEVERITY_ORDER[f.severity])
    return {
        "scan_id": row.id,
        "target": row.target,
        "status": row.status,
        "created_at": row.created_at,
        "total": row.total,
        "findings": [_finding_dict(f) for f in findings],
        "limitations": row.limitations,
        "discovered": row.discovered,
        "analysis": row.analysis,
    }