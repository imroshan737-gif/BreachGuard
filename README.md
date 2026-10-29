# 🛡️ BreachGuard

**An AI-powered security auditor for vibe-coded websites.**

BreachGuard scans websites built with AI coding tools (Lovable, Bolt, v0, Cursor, Vercel, Supabase, Firebase) and finds the security mistakes these sites commonly ship with. Every finding is backed by evidence, graded by confidence, and explained with a fix.

> ⚠️ **Authorized testing only.** Scan only websites you own or have explicit written permission to test. See [Responsible Use](#-responsible-use).

---

## 📌 Why BreachGuard?

AI tools can produce a polished website in minutes, but they rarely produce a secure one. Student and indie projects often go live with:

- API keys and secrets exposed in frontend JavaScript bundles
- Supabase / Firebase databases with Row Level Security off or too open
- Admin pages "protected" only in the frontend, with no backend enforcement
- Missing security headers and insecure cookies
- Exposed `.env`, `.git` folders and source maps

Generic scanners find some of this but aren't tuned for these patterns, and an LLM alone hallucinates vulnerabilities. BreachGuard combines **deterministic checks and a real scanning engine** (for evidence) with **an LLM** (for explanation, prioritization and fixes).

---

## ✨ Features

### Scanning
- URL submission with an ownership/authorization confirmation
- Crawler that maps pages, forms, inputs and API endpoints
- Passive checks:
  - Security headers (CSP, HSTS, X-Content-Type-Options, Referrer-Policy, clickjacking protection)
  - Cookie flags (`Secure`, `HttpOnly`, `SameSite`)
  - Exposed files (`.env`, `.git`, backups, source maps)
  - Secrets and API keys inside JS bundles
  - Supabase / Firebase misconfiguration checks
  - CORS misconfiguration
- Active testing via **OWASP ZAP** (XSS, SQL injection, directory traversal and more)
- Authenticated scanning with owner-provided test accounts
- Role-based access control (RBAC) and IDOR testing
- Dependency and source-code analysis (optional repo upload)

### AI analysis
- Explains each vulnerability in plain language
- Correlates related findings
- Prioritizes by real-world risk, not just scanner severity
- Reviews likely false positives
- Suggests secure code fixes
- **Never marks a finding "Confirmed" without technical evidence**

### Reports and dashboard
- Live scan progress
- Findings grouped by category and severity (Critical / High / Medium / Low / Info)
- Per-finding detail view: evidence, impact, reproduction steps, remediation
- Scan history and comparison between scans (resolved vs. unresolved)
- Downloadable reports (PDF / JSON)
- Honest "scan limitations" section listing what could not be tested

---

## 🏗️ Architecture

```
┌──────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  Next.js UI  │────▶│  FastAPI backend │────▶│  Redis (queue)  │
│  (Vercel)    │◀────│  REST API        │     └────────┬────────┘
└──────────────┘     └────────┬─────────┘              │
                              │                        ▼
                     ┌────────▼─────────┐     ┌─────────────────┐
                     │   PostgreSQL     │◀────│  Celery workers │
                     │ scans, findings  │     │  (isolated)     │
                     └──────────────────┘     └───┬─────────┬───┘
                                                  │         │
                                     ┌────────────▼──┐  ┌───▼────────────┐
                                     │ Custom Python │  │   OWASP ZAP    │
                                     │    checks     │  │   (Docker)     │
                                     └───────────────┘  └────────────────┘
                                                  │
                                           ┌──────▼───────┐
                                           │  LLM agent   │
                                           │ (analysis)   │
                                           └──────────────┘
```

**Scan pipeline:**

1. User submits a URL and confirms authorization
2. Backend validates the target (blocks internal IPs, metadata endpoints, DNS rebinding, unsafe redirects)
3. Job is queued in Redis and picked up by a Celery worker
4. Worker crawls the site, runs passive checks and ZAP
5. All results are normalized into a single `Finding` format
6. The LLM agent analyzes the evidence, correlates findings and drafts fixes
7. Findings are validated and labelled **Confirmed / Likely / Possible**
8. Report is saved to PostgreSQL and shown in the dashboard

---

## 🧰 Tech Stack

| Layer | Technology |
|---|---|
| Frontend | Next.js, React, Tailwind CSS |
| Backend | Python, FastAPI, Pydantic |
| Scanning | OWASP ZAP, custom Python checks (httpx) |
| AI | LLM API with structured JSON outputs |
| Database | PostgreSQL (SQLAlchemy + Alembic) |
| Queue | Celery + Redis |
| Infrastructure | Docker, Docker Compose |
| Testing | pytest, OWASP Juice Shop (deliberately vulnerable target) |

---

## 📁 Project Structure

```
breachguard/
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI entry point
│   │   ├── api/                 # route handlers (scans, reports, auth)
│   │   ├── core/
│   │   │   ├── config.py        # settings and environment
│   │   │   ├── models.py        # Finding, Severity, Confidence
│   │   │   └── validation.py    # target validation (SSRF protection)
│   │   ├── scanner/
│   │   │   ├── headers.py       # security header checks
│   │   │   ├── cookies.py       # cookie flag checks
│   │   │   ├── exposed_files.py # .env, .git, source maps
│   │   │   ├── js_secrets.py    # secrets in JS bundles
│   │   │   ├── baas.py          # Supabase / Firebase checks
│   │   │   ├── crawler.py       # page and endpoint discovery
│   │   │   └── zap_client.py    # OWASP ZAP integration
│   │   ├── agent/               # LLM analysis and report writing
│   │   ├── db/                  # SQLAlchemy models, sessions, migrations
│   │   └── workers/             # Celery tasks
│   ├── tests/
│   └── requirements.txt
├── frontend/                    # Next.js application
├── docs/                        # architecture notes, screenshots
├── docker-compose.yml           # Postgres, Redis, ZAP, Juice Shop
├── .env.example
└── README.md
```

---

## 🚀 Getting Started

### Prerequisites
- Git
- Python 3.11+
- Node.js 20+
- Docker Desktop

### 1. Clone
```bash
git clone https://github.com/<your-username>/breachguard.git
cd breachguard
```

### 2. Configure environment
```bash
cp .env.example .env
```
Edit `.env` and fill in your values:
```env
DATABASE_URL=postgresql://breachguard:password@localhost:5432/breachguard
REDIS_URL=redis://localhost:6379/0
ZAP_API_URL=http://localhost:8090
ZAP_API_KEY=change-me
LLM_API_KEY=your-key-here
BREACHGUARD_ALLOW_LOCAL=0
```

### 3. Start infrastructure
```bash
docker compose up -d
```
This starts PostgreSQL, Redis, OWASP ZAP and Juice Shop (test target).

### 4. Run the backend
```bash
cd backend
python -m venv .venv

# Windows
.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload
```
API docs: http://127.0.0.1:8000/docs

### 5. Run the worker (new terminal)
```bash
cd backend
.venv\Scripts\Activate.ps1
celery -A app.workers.celery_app worker --loglevel=info --pool=solo
```
(`--pool=solo` is needed on Windows.)

### 6. Run the frontend (new terminal)
```bash
cd frontend
npm install
npm run dev
```
App: http://localhost:3000

---

## 🧪 Testing

```bash
cd backend
python -m pytest -v
```

**Test against a deliberately vulnerable app.** To scan local Juice Shop (http://localhost:3001), set this **only on your own machine**:
```env
BREACHGUARD_ALLOW_LOCAL=1
```
Never enable this on any hosted deployment.

---

## 🔌 API Overview

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Service health check |
| POST | `/scan` | Start a scan (`{"url": "...", "authorized": true}`) |
| GET | `/scan/{id}` | Scan status and progress |
| GET | `/scan/{id}/findings` | All findings for a scan |
| GET | `/scan/{id}/report` | Full report (JSON or PDF) |
| GET | `/scans` | Scan history |

### Example finding
```json
{
  "id": "HDR-content-security-policy",
  "title": "Missing Content-Security-Policy",
  "severity": "medium",
  "confidence": "confirmed",
  "url": "https://example.com",
  "description": "CSP limits which scripts can run, reducing the impact of XSS.",
  "evidence": "GET https://example.com returned HTTP 200 without the 'content-security-policy' header.",
  "remediation": "Add a Content-Security-Policy header, e.g. default-src 'self'."
}
```

---

## 🔒 Safety Design

BreachGuard is built so that it cannot easily be abused:

- **Authorization gate:** every scan requires explicit confirmation of ownership or permission
- **Server-side target validation:** blocks localhost, private ranges, link-local and cloud metadata addresses (e.g. `169.254.169.254`), checked on the *resolved IP*
- **Redirect and DNS-rebinding protection:** every hop is re-validated
- **Scope enforcement:** the agent stays within the submitted domain
- **Limits:** caps on request rate, concurrency, duration and scan size
- **Isolation:** scanning workers run separately from the main backend and database
- **No arbitrary execution:** the AI agent can only call a fixed set of approved tools, with no shell and no filesystem access
- **Secret handling:** secrets found in targets are redacted in logs and reports; stored credentials are encrypted
- **Honest reporting:** unconfirmed issues are labelled as such, and untested areas are listed as limitations

---

## 🎯 Severity and Confidence

**Severity** is determined from exploitability, impact and affected asset, not only by the AI.

| Level | Meaning |
|---|---|
| Critical | Direct compromise (e.g. open database, exposed admin credentials) |
| High | Serious flaw likely exploitable (e.g. broken access control) |
| Medium | Weakness that raises risk (e.g. missing CSP) |
| Low | Minor hardening gap |
| Info | Observation, not a vulnerability |

**Confidence**

| Level | Meaning |
|---|---|
| Confirmed | Verified with technical evidence |
| Likely | Strong indicators, not fully verified |
| Possible | Suspicious pattern, needs manual review |

---

## ⚠️ Limitations

- A public URL cannot reveal every backend flaw. Deeper testing needs test accounts, source code, API specs or database policies.
- No scanner guarantees it found everything. A clean report is **not** proof of security.
- A hidden admin route or a missing header is not automatically a serious vulnerability. Findings must be read in context.
- LLM output can be wrong. BreachGuard requires evidence before marking anything as confirmed.

---

## 🗺️ Roadmap and Status

| Phase | Scope | Status |
|---|---|---|
| 0 | Repo, FastAPI skeleton, `Finding` model, target validator, header check | ✅ Done |
| 1 | Cookies, exposed files, JS secrets, Supabase/Firebase checks | ⬜ |
| 2 | PostgreSQL storage, Celery + Redis background scans | ⬜ |
| 3 | Next.js dashboard, report view, history | ⬜ |
| 4 | OWASP ZAP integration | ⬜ |
| 5 | LLM analysis agent | ⬜ |
| 6 | Authenticated scans, RBAC / IDOR testing, source-code analysis | ⬜ |
| 7 | Hardening: auth, quotas, worker isolation, audit logs, fix verification | ⬜ |

---

## ⚖️ Responsible Use

BreachGuard is a **defensive** tool for auditing your own applications.

- Only scan systems you own or have **written permission** to test.
- Do not use it against third-party sites, or to access data or admin functions you are not authorized to reach.
- Unauthorized scanning may be illegal in your country (e.g. under India's IT Act, the US CFAA, the UK Computer Misuse Act).
- The authors accept no liability for misuse.

Found a vulnerability in BreachGuard itself? Please report it privately via GitHub Security Advisories instead of opening a public issue.

---

## 🤝 Contributing

1. Fork the repo
2. Create a branch: `git checkout -b feature/your-feature`
3. Add tests for new checks
4. Open a pull request

New scanner checks should return the standard `Finding` model and include evidence.

---

## 📚 References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP ZAP](https://www.zaproxy.org/)
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)

---

## 📄 License

MIT License. See `LICENSE`.

---

## 👤 Author

**Roshan**, Computer Science and Engineering, BMS Institute of Technology and Management, Bengaluru.

Built as a learning project to make web security testing accessible to student developers.
