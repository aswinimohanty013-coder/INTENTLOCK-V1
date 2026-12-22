# IntentLock — CraftNCode Pitch Deck Outline (10 Slides)

> **Tagline:** *Write security rules in plain English. Compile them to policy. Prove your app obeys them.*

---

### Slide 1 — Title
- **IntentLock** — Plain-English Security Policies, Automated Proof & Live Enforcement
- **Event:** D³ Fest · CraftNCode — IIIT Bhubaneswar
- **Category:** Full-Stack SaaS · Developer Tools · Cybersecurity

### Slide 2 — The Problem
- Traditional scanners flood developers with regex noise — yet miss **business-rule bugs**:
  - *"Support agents can view invoices but never refund over ₹10,000."*
  - *"Company B must never read Company A's invoices."*
  - *"Never leak `password_hash`, `ssn`, or `api_key` to non-admins."*
- Broken authorization (BOLA/IDOR), mass assignment, and bulk export abuse top the **OWASP API Security Top 10** because they are **intent violations**, not syntax errors.

### Slide 3 — The Solution (3 Simple Steps)
1. **Write Rules** — Plain-English security intent (no security DSL needed).
2. **Test & Fix** — Auto-generated attacks test the running app, expose violations with HTTP proof, and enforce policies live.
3. **Try Attacks & Ship** — Test `OFF / Watch / ON` safely, then export `pytest` + GitHub Actions CI.

### Slide 4 — Killer Feature: NL → Testable Policy IR
- Live screenshot of **1. Write Rules** + **Under the Hood → Policy YAML**.
- Example: `"Support agents cannot refund over ₹10,000."`
  - Compiles to typed Policy IR (`numeric_limit`, `max_amount: 10000`, `roles_exempt: [admin]`, `OWASP API6:2023`)
  - Auto-generates **both** a safe test (₹2,500 allowed) and an attack test (₹25,000 blocked)
- **Not a ChatGPT wrapper:** 100% offline deterministic compiler tested on **22/22 diverse phrasings** with strict Pydantic IR validation and inline editable limits.

### Slide 5 — System Architecture
- **UI:** Simple 3-step React + TypeScript + Tailwind console + optional **Under the Hood** engineering panel.
- **Control Plane:** FastAPI + SQLite audit store.
- **Core Engine:** `compiler.py` → `analyzer.py` (Python AST / OpenAPI) → `verifier.py` (httpx live probes + SHA-256 Proof ID) → `generators.py`.
- **Enforcement Middleware:** Wraps `/target-api/*` in **`OFF` / `Watch (Shadow)` / `ON (Enforce)`** mode in **< 1 ms**.

### Slide 6 — Live Demo Numbers (NovaPay Benchmark)
- **10 plain-English rules** → **22 executable HTTP probes**
- **Protection OFF:** **31% safe** — 7/22 passing, **15 real bugs** (BOLA, RBAC, ₹25k refund, PII leak, 120-row export, brute-force login, SSRF metadata IP, mass assignment, missing MFA header)
- **Protection ON:** **100% safe** — **22/22 passing, 0 bugs, 0 false positives**
- **Brute-force 7x burst:** `OFF` → all `200`, `Watch` → flags `would_block`, `ON` → `[200, 200, 200, 200, 200, 429, 429]`
- **Static AST Scan:** **13 routes inspected**, **11 missing auth**, **6 critical**

### Slide 7 — Safe Production Rollout & CI/CD
- **Watch (Shadow) Mode** lets teams verify policies against real traffic with zero breakage before turning on enforcement.
- One-click downloads (all verified syntax-valid):
  - `intentlock.policy.yaml` & `intentlock.policy.json`
  - `test_intentlock_generated.py` (runnable pytest suite)
  - `intentlock-guard.diff` (dynamic FastAPI patch diff reflecting active rules)
  - `.github/workflows/intentlock.yml` (PR security gate)
  - `INTENTLOCK_AUDIT_REPORT.md` (executive proof certificate)

### Slide 8 — Market & SaaS Business Model
- **Customers:** Fast-moving startups, FinTech/HealthTech teams, AI/"vibe-coded" apps shipping to production, compliance teams (DPDP / SOC 2).
- **Model:** Free OSS CLI & compiler → **$49/team/mo Pro** (hosted policy registry, PR gates, Watch-mode trace history) → **Enterprise** (SSO, multi-service sidecar SDKs, signed compliance bundles).

### Slide 9 — What's Next (24h Finale → Production)
- GitHub App posting Before/After Proof Certificates directly on pull requests.
- Node/Express & Next.js middleware adapters alongside Python FastAPI.
- Optional LLM-assisted parser strictly validated against the same Policy IR + probe runner.

### Slide 10 — Judge Q&A Cheat Sheet
- **"Why not Semgrep or ZAP?"** — They scan generic syntax/signatures; IntentLock enforces *your app's business rules* and verifies normal users still pass.
- **"Is this just an LLM wrapper?"** — No: deterministic offline compiler, typed Policy IR, real Python AST scanning, live HTTP verification, `< 1 ms` runtime middleware, and executable exports.
- **"What's the latency cost?"** — Sub-millisecond (~0.2–0.5 ms), printed live via `X-IntentLock-Eval-Ms` on every response.
- **"Can it test another server?"** — Yes: **Under the Hood → External API** accepts any staging URL, and **Code Scan** accepts pasted Python or OpenAPI JSON.
