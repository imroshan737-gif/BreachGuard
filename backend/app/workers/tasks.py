from app.agent.rules import analyze
from app.core.validation import TargetError, validate_target
from app.db.database import SessionLocal
from app.db.tables import FindingRow, ScanRow
from app.scanner.auth_scanner import capture_session
from app.scanner.preflight import check_reachable
from app.scanner.runner import run_checks
from app.workers.celery_app import celery_app


@celery_app.task(name="run_scan")
def run_scan(scan_id: str, active: bool = False, auth: dict | None = None):
    db = SessionLocal()
    try:
        scan = db.get(ScanRow, scan_id)
        if not scan:
            return

        scan.status = "running"
        db.commit()

        try:
            url = validate_target(scan.target)

            state, message = check_reachable(url)
            if state == "fail":
                scan.status = "failed"
                scan.limitations = [message]
                db.commit()
                return

            identities = {"anonymous": None}
            limitations: list[str] = []
            if auth and auth.get("login_url") and auth.get("user_email"):
                try:
                    identities["user"] = capture_session(
                        auth["login_url"], auth["user_email"], auth["user_password"]
                    )
                except Exception as e:
                    limitations.append(
                        f"Could not log in as the test user ({type(e).__name__})."
                    )
                if auth.get("admin_email"):
                    try:
                        identities["admin"] = capture_session(
                            auth["login_url"], auth["admin_email"], auth["admin_password"]
                        )
                    except Exception as e:
                        limitations.append(
                            f"Could not log in as the admin test account ({type(e).__name__})."
                        )

            findings, run_limitations, discovered = run_checks(url, active, identities)
            limitations = limitations + run_limitations
            if state == "warn":
                limitations = [message] + limitations
        except TargetError as e:
            scan.status = "failed"
            scan.limitations = [str(e)]
            db.commit()
            return
        except Exception as e:
            scan.status = "failed"
            scan.limitations = [f"scan crashed: {type(e).__name__}"]
            db.commit()
            return

        analysis = None
        try:
            analysis = analyze(findings, discovered)
        except Exception as e:
            limitations.append(
                f"Summary generation failed ({type(e).__name__}). "
                "The scanner results are unaffected."
            )

        scan.findings = [
            FindingRow(
                finding_id=f.id,
                title=f.title,
                severity=f.severity.value,
                confidence=f.confidence.value,
                url=f.url,
                description=f.description,
                evidence=f.evidence,
                remediation=f.remediation,
            )
            for f in findings
        ]
        scan.total = len(findings)
        scan.limitations = limitations
        scan.discovered = discovered
        scan.analysis = analysis
        scan.status = "completed"
        db.commit()
    finally:
        db.close()