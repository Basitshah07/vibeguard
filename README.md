# VibeGuard — AI-Assisted Application Security & Pre-Deployment Vulnerability Assessment

**Build with AI. Review with VibeGuard. Deploy with greater confidence.**

VibeGuard (SRS v1.0) helps developers, students and indie hackers find security
problems in their apps **before** deployment. Submit a website URL, a public
Git repository, or a ZIP of your code — VibeGuard scans it with built-in
security engines, explains every finding in plain language, gives you a
0–100 security score, and produces a downloadable PDF report.

> **Stack correction vs. the SRS:** the SRS listed "Mongoose" with a Python
> backend — Mongoose is a Node.js ODM and cannot run from Python. This build
> uses **Motor** (the official async MongoDB driver for Python). Everything
> else follows the SRS: Next.js + TypeScript + Tailwind frontend, FastAPI
> backend, MongoDB database.

---

## Run it in VS Code

### Option A — Docker Compose (full stack, recommended)

```bash
cp .env.example .env        # edit SECRET_KEY to a long random string
docker compose up --build
```

- Frontend: http://localhost:3000
- API: http://localhost:8000/api/health · interactive docs at http://localhost:8000/docs
- MongoDB: localhost:27017

### Option B — Two terminals (no Docker)

Terminal 1 — backend (with real MongoDB running locally, **or** the in-memory
dev mode below so it runs even without MongoDB):

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt        # Windows: .venv\Scripts\pip
cp ../.env.example .env
.venv/bin/uvicorn app.main:app --reload --port 8000
# No MongoDB? Dev mode (data is kept in memory only, resets on restart):
#   USE_IN_MEMORY_DB=1 .venv/bin/uvicorn app.main:app --port 8000
```

Terminal 2 — frontend:

```bash
cd frontend
npm install
echo "NEXT_PUBLIC_API_URL=http://localhost:8000" > .env.local
npm run dev        # http://localhost:3000
```

Then: register an account → **New project** (website / Git repo / ZIP) →
open the project → **Start scan** → watch the scan page (it refreshes itself)
→ read findings with plain-language explanations → **Download PDF report**.

> The in-memory store is an *explicit* dev/test fallback (`USE_IN_MEMORY_DB=1`
> or `TESTING=1`). Production always uses Motor + MongoDB.

---

## What is implemented (SRS traceability)

| SRS item | Implementation |
|---|---|
| FR-01 Auth | Register/login/logout, bcrypt hashing, JWT, password-reset flow, per-user ownership on every endpoint |
| FR-02 Dashboard | Totals, Critical/High/Medium/Low counts, recent scans, latest project scores |
| FR-03 Submission | Website URL · public Git repo (shallow clone at scan time, timeout + size caps) · ZIP upload (`.zip` only, 50 MB upload / 200 MB uncompressed / 5000-file caps, zip-slip & absolute-path rejection) |
| FR-04 Scan types | `source_code` / `website` / `combined` — combined is rejected unless the project has both inputs |
| FR-05 Code scan | Built-in pattern engine for Python, JS, TS, Java, PHP, HTML/CSS: SQL injection, XSS, command execution / eval, insecure deserialization, weak crypto, disabled TLS verification, debug mode, wildcard CORS |
| FR-06 Secrets | Regex + entropy detection (AWS keys, `sk-` keys, GitHub/Slack/Google tokens, DB URLs with passwords, private keys, hardcoded assignments). **Full secrets are never stored** — evidence is masked (`sk--****-****-1234`) before it touches the database, the API, or the PDF |
| FR-07 Dependencies | Parses `package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `pom.xml`, `composer.json`; queries the **OSV API** per pinned dependency. If OSV is unreachable, the scan records a coverage limitation — it never invents vulnerabilities |
| FR-08 Website scan | Safe GET-only checks: HTTPS availability, TLS certificate validity, HSTS / CSP / X-Content-Type-Options / X-Frame-Options, cookie Secure/HttpOnly/SameSite, Server-header disclosure, directory-listing signature, exposed `/.env`, `/.git/config`, `/.aws/credentials`, config backups |
| FR-09 Severity | Critical / High / Medium / Low / Info on every finding |
| FR-10 Score | Formula below |
| FR-11 Explanations | Deterministic knowledge base per vulnerability type: simple + technical explanation, impact, remediation, secure code example. Optional LLM enrichment (see below) |
| FR-12 Report | PDF (ReportLab): project + scan info, score, coverage & limitations, severity summary, per-finding details with masked evidence, recommendations. `GET /api/scans/{id}/report`, owner only |
| FR-13 History | Scan history pages + `GET /api/scans/{id}/compare/{other_id}` → new / resolved / persistent findings |
| FR-14 Statuses | `pending → running → completed / failed`, plus `queued`/`cancelled`; scans run asynchronously via FastAPI BackgroundTasks |

**Security of the platform itself (SRS §9):** authorization confirmation is
required for every project ("I own or have permission to scan this target");
website/repo URLs pass an SSRF guard — non-http(s) schemes, `localhost`, and
hosts resolving to private/loopback/link-local/metadata IPs are rejected;
uploaded ZIPs are traversal-checked; untrusted code is **never executed** —
it is only read as text; scanner HTTP clients ignore ambient proxy env vars.

## Security score formula (FR-10)

```
score = max(0, round(100 − Σ deduction(severity) × confidence_factor))
deductions:  Critical 25 · High 10 · Medium 4 · Low 1 · Info 0
confidence:  high ×1.0 · medium ×0.8 · low ×0.5
```

A score of 100 means *no issues were found by the checks that ran* — it is
**not** proof that an application is completely secure.

## AI explanations — honest note (FR-11)

Default mode is a **built-in knowledge base** (no AI key needed): every
explanation is generated only for a finding a scanner actually produced, from
that finding's evidence. If `OPENAI_API_KEY` (or `LLM_API_KEY`) is set, the
simple explanation may additionally be rephrased by the LLM (model
`gpt-4o-mini`); only the finding title/type and the KB text are sent — never
source code or secrets — and any LLM failure silently falls back to the
knowledge-base text.

## API summary

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/auth/register` · `/api/auth/login` · `/api/auth/logout` | Auth (FR-01) |
| POST | `/api/auth/password-reset/request` · `/confirm` | Password reset |
| GET | `/api/dashboard` | FR-02 dashboard data |
| POST | `/api/projects` | Create website/repository/combined project |
| POST | `/api/projects/upload` | Create project from ZIP (multipart) |
| GET | `/api/projects` · `/api/projects/{id}` · `/api/projects/{id}/scans` | Projects + their scans |
| POST | `/api/scans` | Start a scan (async) |
| GET | `/api/scans` · `/api/scans/{id}` | Scan history / status |
| GET | `/api/scans/{id}/findings` | Findings with explanations |
| GET | `/api/scans/{id}/compare/{other_id}` | New / resolved / persistent |
| GET | `/api/scans/{id}/report` | Download PDF report |
| POST | `/api/scans/{id}/cancel` | Cancel a scan |

Interactive OpenAPI docs: http://localhost:8000/docs

## Tests

```bash
cd backend
.venv/bin/python -m pytest -q     # 19 tests
```

Covers Phase 1 auth/dashboard/ownership **plus**: authorization-confirmation
enforcement, zip-slip rejection, non-ZIP rejection, oversized-archive
rejection, SSRF private-URL rejection, scan-type validation, an end-to-end
ZIP → scan → findings (secret/SQLi/weak-crypto) → score < 100 → PDF (`%PDF`,
secret never present in API or PDF), scan comparison, cross-user 404s, and a
website scan against a local test server (missing headers / insecure cookie /
plain HTTP findings).

Frontend production build:

```bash
cd frontend && npm install && npm run build
```

## Architecture

```
frontend/  Next.js 15 (App Router) + TypeScript + Tailwind
           / (public landing page) /login /register /dashboard /projects
           /projects/new /projects/[id] /scans /scans/[id]
           (polling, findings, compare, PDF) + custom 404 + light/dark themes
backend/   FastAPI
           app/routers/     auth, dashboard, projects, scans
           app/scanners/    secrets, code_scan, deps (OSV), website,
                            explanations (KB + optional LLM), orchestrator
           app/services/    source (ZIP/clone), reporting (PDF)
           app/db/store.py  MongoStore (Motor, production) |
                            InMemoryStore (explicit tests/dev only)
           data/            uploaded ZIP extractions + repo clones (DATA_DIR)
```

Scans execute as background tasks in the API process — a deliberate Phase-1
simplicity choice; a Celery/RQ worker is the natural scaling step.

## Deploy / Launch

The app is launch-ready as three hosted pieces: **frontend on Vercel**,
**backend on Render or Railway**, **database on MongoDB Atlas** (free tier).

### 1. MongoDB Atlas (database)

1. Create a free cluster at https://www.mongodb.com/atlas (M0 free tier is enough).
2. Database Access → create a database user with a strong password.
3. Network Access → allow your backend host (or `0.0.0.0/0` to start).
4. Connect → Drivers → copy the connection string, e.g.
   `mongodb+srv://<user>:<password>@<cluster>.mongodb.net/vibeguard?retryWrites=true&w=majority`
   — this is your `MONGODB_URL`.

### 2. Backend — Render (or Railway)

- New Web Service from this repo, root directory `backend/`
  (Railway: same settings; it also reads `backend/Dockerfile` if you prefer Docker).
- Build command: `pip install -r requirements.txt`
- Start command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- Environment variables:
  - `SECRET_KEY` — a long random string (at least 32 characters; generate one,
    never reuse the example value)
  - `MONGODB_URL` — the Atlas connection string from step 1
  - `DATABASE_NAME=vibeguard`
  - `FRONTEND_URL` — your deployed frontend origin, e.g. `https://vibeguard.vercel.app`
    (the backend's CORS allows exactly this origin — no trailing slash)

### 3. Frontend — Vercel

- Import this repo into Vercel and set the **root directory to `frontend/`**
  (framework preset: Next.js — no build settings to change).
- Environment variable: `NEXT_PUBLIC_API_URL` — your deployed backend origin,
  e.g. `https://vibeguard-api.onrender.com` (no trailing slash).
- Deploy. Then go back to the backend and make sure `FRONTEND_URL` matches the
  final Vercel domain exactly (including any custom domain), and redeploy the backend.

### Pre-launch checklist

- [ ] `SECRET_KEY` changed to a long random value, set only in the host's env settings (never committed)
- [ ] `.env` files are **not** committed anywhere (`.gitignore` already covers them)
- [ ] `FRONTEND_URL` (backend) and `NEXT_PUBLIC_API_URL` (frontend) point at each other's real deployed origins
- [ ] `USE_IN_MEMORY_DB` / `TESTING` are **unset** in production — production must use MongoDB
- [ ] `ALLOW_PRIVATE_SCAN_TARGETS` is **unset** in production (it weakens SSRF protection)
- [ ] Custom domain attached on Vercel + backend host; HTTPS is automatic on Vercel/Render/Railway —
      confirm both open over `https://` and that login works end-to-end on the real domain
- [ ] Register a test account on the live site, run one ZIP scan and one website scan, download the PDF

## Honest limitations

- **MongoDB was not tested live in the build environment** (no Mongo server
  or Docker there). The Motor `MongoStore` implements the same store
  interface as the fully tested in-memory store; the first live check is
  `docker compose up` on your machine.
- The code scanner is **pattern-based** (like a lightweight linter), not a
  full data-flow analyzer — it can miss subtle issues and occasionally flag a
  safe pattern for review. Semgrep/Bandit/Gitleaks/Trivy binaries are *not*
  required; the built-in engines are the guaranteed path.
- Dependency checking needs network access to `api.osv.dev`; offline scans
  record the limitation in the coverage summary instead of guessing.
- Password-reset **email delivery** is not wired (no SMTP provider chosen);
  the flow works end-to-end, and in testing/in-memory mode only, the reset
  token is returned in the response so the flow can be exercised.
- `ALLOW_PRIVATE_SCAN_TARGETS=1` exists for local testing only (e.g. scanning
  your own `localhost` app) and must never be enabled in production.
- Private Git repositories are not supported (public http(s) clone only);
  JWT logout is client-side token discard (no server denylist).
