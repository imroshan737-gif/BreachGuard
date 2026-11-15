import os
import uuid
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.quota import check_and_consume
from app.core.security import (
    create_session,
    get_user_id_from_token,
    hash_password,
    verify_password,
)
from app.core.validation import TargetError, validate_target
from app.db.database import Base, engine, get_db
from app.db.tables import AuditRow, FindingRow, ScanRow, UserRow
from app.scanner.runner import SEVERITY_ORDER
from app.workers.tasks import run_scan

# Scans started without a BreachGuard account are stored under this hidden user.
GUEST_ID = "guest"

# Set BREACHGUARD_ALLOW_GUESTS=0 in .env to require login (e.g. on a hosted deployment).
ALLOW_GUESTS = os.getenv("BREACHGUARD_ALLOW_GUESTS", "1") == "1"


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        if not db.get(UserRow, GUEST_ID):
            db.add(
                UserRow(
                    id=GUEST_ID,
                    email="guest@breachguard.local",
                    password_hash="!",  # not a valid hash, so nobody can log in as guest
                )
            )
            db.commit()
    yield


app = FastAPI(title="BreachGuard", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)


def get_current_user(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> UserRow:
    """Login required (used for history and account routes)."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Not logged in")
    token = authorization.removeprefix("Bearer ").strip()
    user_id = get_user_id_from_token(token)
    if not user_id:
        raise HTTPException(401, "Session expired, please log in again")
    user = db.get(UserRow, user_id)
    if not user:
        raise HTTPException(401, "Not logged in")
    return user


def get_optional_user(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> UserRow | None:
    """Login optional: returns None for guests instead of raising."""
    if not authorization or not authorization.startswith("Bearer "):
        return None
    user_id = get_user_id_from_token(authorization.removeprefix("Bearer ").strip())
    if not user_id:
        return None
    return db.get(UserRow, user_id)


class SignupRequest(BaseModel):
    email: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


class ScanRequest(BaseModel):
    url: str
    authorized: bool
    active: bool = False
    # Optional test account on the TARGET site (all of these may be omitted)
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


@app.post("/auth/signup")
def signup(req: SignupRequest, db: Session = Depends(get_db)):
    email = req.email.strip().lower()
    if "@" not in email or len(req.password) < 8:
        raise HTTPException(400, "Enter a valid email and a password of at least 8 characters")
    if db.scalar(select(UserRow).where(UserRow.email == email)):
        raise HTTPException(400, "An account with this email already exists")

    user = UserRow(id=str(uuid.uuid4()), email=email, password_hash=hash_password(req.password))
    db.add(user)
    db.commit()
    return {"token": create_session(user.id), "email": user.email}


@app.post("/auth/login")
def login(req: LoginRequest, db: Session = Depends(get_db)):
    email = req.email.strip().lower()
    user = db.scalar(select(UserRow).where(UserRow.email == email))
    if (
        not user
        or user.id == GUEST_ID
        or not verify_password(req.password, user.password_hash)
    ):
        raise HTTPException(401, "Incorrect email or password")
    return {"token": create_session(user.id), "email": user.email}


@app.get("/auth/me")
def me(user: UserRow = Depends(get_current_user)):
    return {"email": user.email}


@app.post("/scan")
def start_scan(
    req: ScanRequest,
    request: Request,
    user: UserRow | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    if user is None and not ALLOW_GUESTS:
        raise HTTPException(401, "Please log in to run a scan")

    owner_id = user.id if user else GUEST_ID
    client_ip = request.client.host if request.client else "unknown"
    # Logged-in users are limited per account, guests per IP address.
    quota_key = user.id if user else f"ip:{client_ip}"

    if not req.authorized:
        raise HTTPException(400, "You must confirm you are authorized to test this site")
    try:
        url = validate_target(req.url)
    except TargetError as e:
        raise HTTPException(400, str(e))

    quota_error = check_and_consume(quota_key, req.active)
    if quota_error:
        raise HTTPException(429, quota_error)

    # Target-site test account is optional: only used when all three are given.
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
    db.add(ScanRow(id=scan_id, user_id=owner_id, target=url, status="queued", total=0, limitations=[]))
    db.add(AuditRow(user_id=owner_id, scan_id=scan_id, target=url, active=req.active))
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
def list_scans(user: UserRow = Depends(get_current_user), db: Session = Depends(get_db)):
    """History is only for logged-in users; guest scans are never listed."""
    rows = db.scalars(
        select(ScanRow)
        .where(ScanRow.user_id == user.id)
        .order_by(ScanRow.created_at.desc())
        .limit(50)
    ).all()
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
def get_scan(
    scan_id: str,
    user: UserRow | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    row = db.get(ScanRow, scan_id)
    if not row:
        raise HTTPException(404, "Scan not found")
    # Guest scans are viewable by anyone holding the (unguessable) scan id.
    # Everyone else's scans are private to their owner.
    if row.user_id != GUEST_ID and (user is None or row.user_id != user.id):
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