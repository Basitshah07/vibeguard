<div align="center">

# 🛡️ VibeGuard

### Build with AI. Review with VibeGuard. Deploy with greater confidence.

**AI-assisted application security & pre-deployment vulnerability assessment**

[![Next.js](https://img.shields.io/badge/Next.js-15-black?logo=next.js)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5-blue?logo=typescript)](https://www.typescriptlang.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Python%203.12-009688?logo=fastapi)](https://fastapi.tiangolo.com/)
[![MongoDB](https://img.shields.io/badge/MongoDB-Motor-47A248?logo=mongodb)](https://www.mongodb.com/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind%20CSS-3-38B2AC?logo=tailwindcss)](https://tailwindcss.com/)

</div>

---

AI coding tools write fast — but they also leak API keys, ship SQL injection,
and forget security headers. **VibeGuard scans your app before deployment**,
explains every problem in plain language, gives you a **0–100 security score**,
and produces a downloadable PDF report.

Built for developers, CS students, indie hackers, startups and vibe coders who
want a security review they can actually understand — no pentesting background
required.

## 📸 Screenshots

Real screens from the running app (live at https://vibeguard-delta-olive.vercel.app):

![VibeGuard home](docs/screenshots/home.svg)

*Home — submit a website URL, public Git repo, or ZIP for scanning.*

![Scan report](docs/screenshots/scan-report.svg)

*Scan report — 0–100 security score with findings explained in plain language.*

![Projects with scores](docs/screenshots/projects.svg)

*Project history with security scores.*

## ✨ What it does

Submit your app **three ways** — a website URL, a public Git repository, or a
ZIP of your code — and VibeGuard runs six checks in one scan:

| Engine | What it catches |
|---|---|
| 🔍 **Source-code scan** | SQL injection, XSS, `eval`/command execution, insecure deserialization, weak crypto, disabled TLS verification, debug mode, wildcard CORS (Python, JS, TS, Java, PHP, HTML/CSS) |
| 🔑 **Secret detection** | Leaked AWS keys, `sk-` API keys, GitHub/Slack/Google tokens, DB URLs with passwords, private keys. Secrets are **masked before storage** — the full value never touches the database, API, or PDF |
| 📦 **Dependency check** | Parses `package.json`, `requirements.txt`, `pyproject.toml`, `pom.xml`, `composer.json` and checks every pinned library against the [OSV vulnerability database](https://osv.dev/) |
| 🌐 **Website scan** | Safe, read-only checks: HTTPS & TLS validity, HSTS / CSP / X-Content-Type-Options / X-Frame-Options, cookie flags, exposed `/.env`, `/.git/config`, directory listing |
| 💬 **Plain-language explanations** | Every finding explained twice — in simple words for beginners, and in technical depth — with impact and a secure code example |
| 📄 **PDF reports & history** | Professional report per scan, scan history, and comparison (new / resolved / persistent findings) |

### Example result

A deliberately vulnerable sample app (hardcoded AWS key, SQL injection,
`eval()` on user input, MD5 password hashing, debug mode on) scored
**33/100 with 7 findings** — 1 Critical, 4 High, 2 Medium — each with a
plain-English explanation and fix code.

## 🔢 Security score

```
score = max(0, round(100 − Σ deduction(severity) × confidence_factor))
deductions:  Critical 25 · High 10 · Medium 4 · Low 1 · Info 0
confidence:  high ×1.0 · medium ×0.8 · low ×0.5
```

A score of 100 means *no issues were found by the checks that ran* — it is
**not** proof that an application is completely secure.

## 🚀 Quick start

### Option A — Docker Compose (full stack)

```bash
cp .env.example .env        # set SECRET_KEY to a long random string
docker compose up --build
```

- Frontend: http://localhost:3000
- API docs: http://localhost:8000/docs

### Option B — Two terminals (no Docker)

```bash
# Terminal 1 — backend
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
USE_IN_MEMORY_DB=1 .venv/bin/uvicorn app.main:app --port 8000
# (in-memory dev mode — data resets on restart; omit the env var to use MongoDB)

# Terminal 2 — frontend
cd frontend
npm install
npm run dev        # http://localhost:3000
```

Then: register → **New project** (website / Git repo / ZIP) → **Start scan** →
read findings → **Download PDF report**.

## 🏗️ Architecture

```
frontend/  Next.js 15 (App Router) + TypeScript + Tailwind CSS
           Landing · Login/Register · Dashboard · Projects · Scan reports
           Light/dark themes, live scan polling, findings, compare, PDF
backend/   FastAPI (Python 3.12)
           app/routers/     auth · dashboard · projects · scans
           app/scanners/    secrets · code patterns · dependencies (OSV)
                            website checks · explanations · orchestrator
           app/services/    safe ZIP extraction · repo clone · PDF reports
           app/db/          Motor + MongoDB (production)
                            in-memory store (explicit dev/test fallback)
```

**Security of the platform itself:** every project requires an ownership /
permission confirmation; target URLs pass an SSRF guard (private, loopback and
metadata addresses are rejected); ZIP uploads are traversal-checked
(zip-slip, size and file-count caps); untrusted code is **never executed** —
it is only read as text; auth uses bcrypt + JWT with per-user ownership on
every endpoint.

## 🧪 Tests

```bash
cd backend && .venv/bin/python -m pytest -q     # 19 tests
cd frontend && npm run build                   # production build
```

Coverage includes auth & ownership, SSRF rejection, zip-slip rejection,
scan-type validation, an end-to-end ZIP → scan → findings → score → PDF flow
(verifying secrets never appear in API or PDF), scan comparison, and a website
scan against a local test server.

## 📡 API summary

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/auth/register` · `/api/auth/login` · `/api/auth/logout` | Authentication |
| GET | `/api/dashboard` | Totals, severity counts, recent scans |
| POST | `/api/projects` · `/api/projects/upload` | Create project (URL/repo · ZIP) |
| GET | `/api/projects` · `/api/projects/{id}` | Projects and their scans |
| POST | `/api/scans` | Start an async scan |
| GET | `/api/scans/{id}` · `/api/scans/{id}/findings` | Status and findings |
| GET | `/api/scans/{id}/compare/{other_id}` | New / resolved / persistent |
| GET | `/api/scans/{id}/report` | Download PDF report |

Interactive OpenAPI docs at http://localhost:8000/docs when running locally.

## ⚠️ Honest limitations

- The code scanner is **pattern-based** (like a lightweight linter), not a
  full data-flow analyzer — it can miss subtle issues and occasionally flag a
  safe pattern for review.
- Dependency checks need network access to `api.osv.dev`; offline scans record
  the limitation in the coverage summary instead of guessing.
- Explanations come from a built-in knowledge base by default; optional LLM
  rephrasing is available with `OPENAI_API_KEY` (only finding titles and KB
  text are sent — never source code or secrets).
- Private Git repositories are not supported yet (public http(s) clone only).
- Password-reset email delivery is not wired to an SMTP provider yet.

## 🤝 Responsible use

Only scan applications you own or have explicit permission to test. VibeGuard
performs safe, read-only checks — no exploitation, no destructive testing, no
unauthorized access. A clean scan is a strong signal, not a guarantee.

---

<div align="center">

**VibeGuard** — find the problems before your users do.

Built by [Basit Shah](https://github.com/Basitshah07)

</div>
