import json
import re
from urllib.parse import urlparse

from app.scanner.cookies import BY_DESIGN_JS_READABLE

SEVERITY_WEIGHT = {"critical": 100, "high": 70, "medium": 40, "low": 15, "info": 5}
CONFIDENCE_WEIGHT = {"confirmed": 1.0, "likely": 0.8, "possible": 0.5}
BONUS = [
    ("EXP-", 20),
    ("JS-SECRET", 20),
    ("JS-SUPABASE-SERVICE", 20),
    ("SBP-", 15),
    ("FBP-", 15),
    ("API-", 10),
    ("STK-", -10),
    ("ACC-", 25),
]
TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")

HEADER_VALUES = {
    "content-security-policy": ("Content-Security-Policy-Report-Only", "default-src 'self'"),
    "strict-transport-security": ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    "x-content-type-options": ("X-Content-Type-Options", "nosniff"),
    "referrer-policy": ("Referrer-Policy", "strict-origin-when-cross-origin"),
    "x-frame-options": ("X-Frame-Options", "DENY"),
}

REASONS = [
    ("EXP-", "A private file can be downloaded by anyone, so treat its contents as stolen."),
    ("JS-SUPABASE-SERVICE", "This master key skips every database rule."),
    ("JS-SECRET", "A private key is visible in code that every visitor downloads."),
    ("SBP-", "Strangers can read this table without logging in."),
    ("FBP-", "Strangers can read this database without logging in."),
    ("API-", "This endpoint hands data to people who are not logged in."),
    ("CORS-", "Other websites can read responses meant for your logged-in visitors."),
    ("HDR-", "Quick to fix, and one change closes several attack paths."),
    ("CKE-", "Weak cookie settings make login cookies easier to steal."),
    ("ZAP-", "Reported by the deep scanner. Open it to see where it was found."),
    ("ACC-", "An admin-only area answered a lower-privileged identity."),
]


def _clip(text: str, limit: int) -> str:
    return (text or "").strip()[:limit]


def priority_score(f) -> float:
    sev = SEVERITY_WEIGHT[f.severity.value]
    bonus = next((b for p, b in BONUS if f.id.startswith(p)), 0)
    return max(sev + bonus, 0) * CONFIDENCE_WEIGHT[f.confidence.value]


def _reason(f) -> str:
    return next(
        (t for p, t in REASONS if f.id.startswith(p)),
        f"Rated {f.severity.value} by the scanner.",
    )


def _path(url: str) -> str:
    return urlparse(url).path or "/"


def _missing_headers(f) -> list[str]:
    if f.id == "HDR-group":
        m = re.search(r"without: (.+?)\.?$", f.evidence)
        names = [n.strip() for n in m.group(1).split(",")] if m else []
    else:
        names = [f.id[4:]]
    return [n for n in names if n in HEADER_VALUES]


def _headers_fix(f, stack: list[str]) -> tuple[str, str]:
    names = _missing_headers(f)
    if not names:
        return "", ""
    items = [
        {"key": HEADER_VALUES[n][0], "value": HEADER_VALUES[n][1]} for n in names
    ]
    if "Next.js" in stack:
        body = json.dumps(items, indent=2)
        snippet = (
            "// next.config.js\nmodule.exports = {\n  async headers() {\n"
            f'    return [{{ source: "/(.*)", headers: {body} }}];\n  }},\n}};'
        )
        where = "Put this in next.config.js and redeploy."
    elif "Vercel" in stack:
        snippet = json.dumps(
            {"headers": [{"source": "/(.*)", "headers": items}]}, indent=2
        )
        where = "Save this as vercel.json in the root of your project and redeploy."
    elif "Netlify" in stack:
        lines = "\n".join(f"  {i['key']}: {i['value']}" for i in items)
        snippet = f"# _headers\n/*\n{lines}"
        where = "Save this as a file named _headers in your publish folder and redeploy."
    else:
        snippet = "\n".join(f"{i['key']}: {i['value']}" for i in items)
        where = "Add these as response headers in your hosting or server settings."
    if "content-security-policy" in names:
        where += (
            " The CSP starts in Report-Only mode because a strict policy can "
            "block your own scripts. Watch the browser console, then tighten it."
        )
    return snippet, where


def _explain_one(f, stack: list[str]) -> dict:
    fid = f.id
    expl, snippet, note, fp = "", "", "", False

    if fid.startswith("HDR-"):
        names = _missing_headers(f)
        expl = (
            f"Your site doesn't send {len(names) or 'some'} standard browser "
            "safety setting(s)"
            + (": " + ", ".join(names) if names else "")
            + ". Each one blocks a common attack, and they can all be added in one place."
        )
        snippet, note = _headers_fix(f, stack)

    elif fid.startswith("CKE-"):
        cut = fid.rfind("-")
        name, flag = _clip(fid[4:cut], 60), fid[cut + 1:]
        expl = {
            "secure": f"The cookie '{name}' can travel over an unprotected connection, so someone on the same network could read it.",
            "httponly": f"Scripts running on the page can read the cookie '{name}'.",
            "samesite": f"The cookie '{name}' is also sent on requests that start from other websites.",
        }.get(flag, f"The cookie '{name}' has weak settings.")
        snippet = f"Set-Cookie: {name}=...; Secure; HttpOnly; SameSite=Lax; Path=/"
        if name.lower() in BY_DESIGN_JS_READABLE and flag == "httponly":
            fp = True
            note = (
                "Anti-forgery cookies are usually meant to be readable by "
                "scripts. Only worry if this is your login cookie."
            )

    elif fid.startswith("EXP-"):
        expl = (
            f"A private file ({_path(f.url)}) can be downloaded by anyone who "
            "knows its address. Treat everything inside it as already stolen."
        )
        if ".git" in fid:
            snippet = (
                "# Keep the .git folder out of your public/ or build output\n"
                "# Rotate any password or key that was ever committed"
            )
        elif "backup" in fid:
            snippet = (
                "# Delete the backup from your website folder\n"
                "# Rotate the database password"
            )
        else:
            snippet = (
                "# Move the file out of your public/ or web root folder\n"
                "# Make sure .gitignore contains:\n.env\n.env.*\n"
                "# Rotate every key that was inside it"
            )
        note = "Rotating the keys matters more than deleting the file, because it may already have been copied."

    elif fid.startswith("JS-SUPABASE-SERVICE"):
        expl = (
            "The master Supabase key (service_role) is inside your public code. "
            "It skips every database rule, so anyone can read, change or delete all your data."
        )
        snippet = (
            "# Supabase: Project Settings > API > rotate the JWT secret\n"
            "# Frontend: use ONLY the anon key\n"
            "# service_role belongs only in server-side code"
        )
        note = "Do this before anything else."

    elif fid.startswith("JS-SUPABASE-ANON"):
        fp = True
        expl = (
            "Your site uses Supabase and its public key is visible. That is "
            "normal. It is only safe if Row Level Security is on for every table."
        )
        snippet = (
            "-- Run in the Supabase SQL editor, for each table\n"
            "alter table public.your_table enable row level security;"
        )
        note = "Check Supabase > Authentication > Policies, or run the Security Advisor."

    elif fid.startswith("JS-SECRET"):
        expl = (
            "A private key was found in the code every visitor downloads. "
            "Anyone can copy it and use your account or services."
        )
        snippet = (
            "# Revoke the key at the provider and create a new one\n"
            "# Keep the new key in a server-only environment variable\n"
            "# (never in VITE_* or NEXT_PUBLIC_* variables)\n"
            "# Have your frontend call your own server route instead"
        )
        if f.title.startswith("Google API key"):
            fp = True
            note = (
                "Google API keys used for Firebase or Maps are often public by "
                "design. Restrict this one by website and API in Google Cloud Console."
            )
        else:
            note = "Rotate it even if you are unsure, because a leaked key cannot be made private again."

    elif fid.startswith("JS-SOURCEMAP"):
        expl = "A file that reveals your original, readable source code is available to everyone."
        if "Next.js" in stack:
            snippet = "// next.config.js\nmodule.exports = { productionBrowserSourceMaps: false };"
        elif "Vite" in stack:
            snippet = "// vite.config.ts\nexport default defineConfig({\n  build: { sourcemap: false },\n});"
        else:
            snippet = "# Turn off production source maps in your build settings, or block .map files on your server"

    elif fid.startswith("SBP-"):
        table = fid[4:]
        ok = bool(TABLE_RE.match(table))
        shown = f"'{table}'" if ok else "one of your tables"
        t = table if ok else "your_table"
        expl = (
            f"Anyone can read rows from {shown} without logging in, using the "
            "public key that is in your site's code. If it holds private data, "
            "it is already exposed."
        )
        snippet = (
            "-- Run in the Supabase SQL editor\n"
            f"alter table public.{t} enable row level security;\n\n"
            "-- Example: each user reads only their own rows (adjust the column)\n"
            'create policy "Users read own rows"\n'
            f"on public.{t} for select\n"
            "using (auth.uid() = user_id);"
        )
        note = "If this table is meant to be public (for example a list of posts), this is expected."

    elif fid.startswith("FBP-"):
        expl = (
            "Your Firebase database has no lock. Anyone who finds its address "
            "can read what is stored in it."
        )
        snippet = (
            '{\n  "rules": {\n    ".read": "auth != null",\n    ".write": "auth != null"\n  }\n}'
        )
        note = "Paste this in Firebase console > Realtime Database > Rules, then limit access per user."

    elif fid.startswith("API-"):
        expl = (
            f"Anyone can open {_path(f.url)} without logging in and receive data. "
            "The server is not checking who is asking."
        )
        snippet = (
            "// At the top of this endpoint, on the server\n"
            "const user = await getUserFromSession(request);\n"
            'if (!user) return new Response("Unauthorized", { status: 401 });\n'
            'if (!user.isAdmin) return new Response("Forbidden", { status: 403 });'
        )
        note = "If this data is meant to be public, this is fine."

    elif fid.startswith("CORS-"):
        expl = (
            "Your server tells browsers that any website may read its "
            "responses, so another site could read data meant for your visitors."
        )
        snippet = (
            'const allowed = ["https://your-site.com"];\n'
            "if (allowed.includes(origin)) {\n"
            '  res.setHeader("Access-Control-Allow-Origin", origin);\n'
            "}"
        )

    elif fid.startswith("STK-"):
        expl = (
            "This is a reminder list, not a bug. A scan from outside cannot see "
            "your backend rules, and these are the places AI-built apps most "
            "often go wrong."
        )
        note = "Nothing is wrong yet. Tick through the list."

    elif fid.startswith("ZAP-"):
        expl = "The deep scanner (OWASP ZAP) reported: " + _clip(f.description, 300)

    else:
        expl = _clip(f.description, 300)

    return {
        "explanation": _clip(expl, 800),
        "fix_snippet": _clip(snippet, 1500),
        "likely_false_positive": fp,
        "note": _clip(note, 400),
    }


def _related(findings) -> list[dict]:
    def ids(*prefixes):
        return list(dict.fromkeys(
            f.id for f in findings if any(f.id.startswith(p) for p in prefixes)
        ))

    anon, svc = ids("JS-SUPABASE-ANON"), ids("JS-SUPABASE-SERVICE")
    tables, api = ids("SBP-"), ids("API-")
    env = ids("EXP-.env")
    secrets = ids("JS-SECRET", "JS-SUPABASE-SERVICE")
    cors, cookies = ids("CORS-reflect-creds"), ids("CKE-")

    out = []

    def add(group: list[str], story: str):
        group = list(dict.fromkeys(group))
        if len(group) >= 2:
            out.append({"finding_ids": group, "story": story})

    if anon and tables:
        names = ", ".join(i[4:] for i in tables[:3])
        add(
            anon + tables,
            "Your site publishes its Supabase public key (normal), and with that "
            f"key strangers can read these table(s): {names}. Together, your data "
            "can be read straight from a browser. Turning on Row Level Security "
            "fixes both at once.",
        )
    if svc and (anon or tables):
        add(
            svc + anon + tables,
            "A Supabase master key is exposed in your code next to the project's "
            "other details. Anyone holding it can read and change everything, "
            "whatever your policies say. Rotate it first, then review the policies.",
        )
    if env and secrets:
        add(
            env + secrets,
            "Secrets are exposed in two places: a downloadable config file and "
            "your site's code. Rotate every key from both, not just one.",
        )
    if tables and api:
        add(
            tables + api,
            "Two different routes hand data to strangers: a database table and an "
            "API endpoint. Fixing only one leaves the other open.",
        )
    if cors and cookies:
        add(
            cors + cookies,
            "Your server lets any website read its responses while allowing "
            "cookies, and some cookies have weak settings. Together, another "
            "site could act as a logged-in visitor.",
        )
    return out[:5]


def _summary(findings, priorities, stack) -> str:
    real = [f for f in findings if f.severity.value != "info"]
    info_n = len(findings) - len(real)
    titles = {f.id: f.title for f in findings}

    if not real:
        text = "No significant issues were found by the checks that ran."
    else:
        counts: dict[str, int] = {}
        for f in real:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        parts = [
            f"{counts[lvl]} {lvl}"
            for lvl in ("critical", "high", "medium", "low")
            if counts.get(lvl)
        ]
        text = f"BreachGuard found {len(real)} issue(s) worth fixing ({', '.join(parts)})."
        if priorities:
            text += " Start with: " + "; ".join(
                titles.get(p["finding_id"], p["finding_id"]) for p in priorities
            ) + "."
    if info_n:
        text += f" There are also {info_n} informational note(s)."
    if stack:
        text += " Detected stack: " + ", ".join(stack) + "."
    text += (
        " Automated checks cannot see your backend rules, so this does not "
        "prove the site is secure."
    )
    return _clip(text, 1200)


def analyze(findings, discovered: dict) -> dict:
    stack = list((discovered or {}).get("stack", []))
    per_finding = {f.id: _explain_one(f, stack) for f in findings}

    candidates = [
        f for f in findings
        if f.severity.value != "info" and not per_finding[f.id]["likely_false_positive"]
    ]
    candidates.sort(key=priority_score, reverse=True)
    priorities = [
        {"finding_id": f.id, "reason": _reason(f)} for f in candidates[:3]
    ]

    return {
        "summary": _summary(findings, priorities, stack),
        "top_priorities": priorities,
        "per_finding": per_finding,
        "related": _related(findings),
        "model": "rules",
    }