import re
import time
from urllib.parse import urlparse

import httpx

from app.core.config import ZAP_API_KEY, ZAP_API_URL
from app.core.models import Confidence, Finding, Severity

SPIDER_MINUTES = 2
SPIDER_MAX_CHILDREN = 50
PASSIVE_WAIT_SECONDS = 90
ACTIVE_MAX_SECONDS = 300

# ZAP alerts that duplicate checks BreachGuard already does
SKIP_PLUGINS = {
    "10010", "10011", "10020", "10021", "10035",
    "10038", "10054", "10055", "10098",
}
RISK = {
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
    "Informational": Severity.INFO,
}
RISK_RANK = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}
CONF = {"High": Confidence.LIKELY, "Medium": Confidence.POSSIBLE, "Low": Confidence.POSSIBLE}
CONF_RANK = {"High": 0, "Medium": 1, "Low": 2}
TAG_RE = re.compile(r"<[^>]+>")


def _clean(text: str, limit: int = 600) -> str:
    return TAG_RE.sub("", text or "").strip()[:limit]


def alerts_to_findings(alerts: list[dict], url: str) -> list[Finding]:
    groups: dict = {}
    for a in alerts:
        pid = str(a.get("pluginId", ""))
        if pid in SKIP_PLUGINS or a.get("risk") not in RISK or a.get("confidence") not in CONF:
            continue
        g = groups.setdefault(
            (pid, a.get("alert", "")),
            {"urls": [], "params": set(), "alert": a},
        )
        if a.get("url") and a["url"] not in g["urls"]:
            g["urls"].append(a["url"])
        if a.get("param"):
            g["params"].add(a["param"])
        best = g["alert"]
        if (RISK_RANK[a["risk"]], CONF_RANK[a["confidence"]]) < (
            RISK_RANK[best["risk"]], CONF_RANK[best["confidence"]]
        ):
            g["alert"] = a

    findings = []
    for (pid, name), g in groups.items():
        a = g["alert"]
        cwe = str(a.get("cweid", ""))
        desc = _clean(a.get("description", ""))
        if cwe not in ("", "-1", "0"):
            desc += f" (CWE-{cwe})"
        urls = g["urls"][:3]
        evidence = (
            f"OWASP ZAP reported this at {len(g['urls'])} URL(s), for example: "
            + ", ".join(urls)
            + "."
        )
        if g["params"]:
            evidence += " Parameters involved: " + ", ".join(sorted(g["params"])[:5]) + "."
        evidence += " ZAP's raw response snippets are not stored."
        findings.append(
            Finding(
                id=f"ZAP-{pid}",
                title=name or "OWASP ZAP finding",
                severity=RISK[a["risk"]],
                confidence=CONF[a["confidence"]],
                url=g["urls"][0] if g["urls"] else url,
                description=desc or "Reported by OWASP ZAP.",
                evidence=evidence,
                remediation=_clean(a.get("solution", ""))
                or "See the OWASP ZAP alert reference for this issue.",
            )
        )
    return findings


class _Zap:
    def __init__(self):
        self.client = httpx.Client(base_url=ZAP_API_URL, timeout=120)

    def call(self, path: str, **params) -> dict:
        params["apikey"] = ZAP_API_KEY
        r = self.client.get(f"/JSON/{path}/", params=params)
        r.raise_for_status()
        return r.json()

    def close(self):
        self.client.close()


def run_zap(url: str, active: bool = False) -> tuple[list[dict], list[str]]:
    """Returns (raw ZAP alerts, notes for the limitations list)."""
    z = _Zap()
    notes: list[str] = []
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    try:
        z.call("core/action/newSession", name="breachguard", overwrite="true")
        ctx = z.call("context/action/newContext", contextName="target")["contextId"]
        z.call(
            "context/action/includeInContext",
            contextName="target",
            regex="^https?://" + re.escape(parsed.netloc) + "(/.*)?$",
        )
        z.call("spider/action/setOptionMaxDuration", Integer=SPIDER_MINUTES)
        z.call("core/action/accessUrl", url=url, followRedirects="false")

        spider = z.call(
            "spider/action/scan",
            url=url,
            maxChildren=SPIDER_MAX_CHILDREN,
            recurse="true",
            contextName="target",
            subtreeOnly="false",
        )["scan"]
        end = time.time() + SPIDER_MINUTES * 60 + 30
        while time.time() < end:
            if z.call("spider/view/status", scanId=spider)["status"] == "100":
                break
            time.sleep(2)

        end = time.time() + PASSIVE_WAIT_SECONDS
        while time.time() < end:
            if z.call("pscan/view/recordsToScan")["recordsToScan"] == "0":
                break
            time.sleep(2)

        if active:
            scan = z.call("ascan/action/scan", url=url, recurse="true", contextId=ctx)["scan"]
            end = time.time() + ACTIVE_MAX_SECONDS
            while time.time() < end:
                if z.call("ascan/view/status", scanId=scan)["status"] == "100":
                    break
                time.sleep(3)
            else:
                z.call("ascan/action/stop", scanId=scan)
                notes.append(
                    "The active test hit its time limit and was stopped, "
                    "so it may be incomplete."
                )
        else:
            notes.append(
                "Active attack-style tests (injection, XSS) were not run. "
                "Only passive analysis was done."
            )

        alerts = z.call("core/view/alerts", baseurl=origin, start=0, count=500)["alerts"]
        return alerts, notes
    finally:
        z.close()