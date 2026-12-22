# IntentLock

> **Write what your app is allowed to do in plain English. IntentLock turns those rules into enforceable security policies and proves your app obeys them.**

Built for **CraftNCode (D³ Fest, IIIT Bhubaneswar)** — Full-Stack SaaS · Developer Tools · Cybersecurity.

---

## The Problem (In One Sentence)

Security scanners catch syntax typos, **not broken business rules** — like a support agent refunding ₹50,000 instead of ₹10,000, Company B reading Company A's invoices, or an API leaking `ssn` and `password_hash`.

## The Solution: 3 Simple Steps

1. **Write Rules (`1. Write Rules`)** — Type plain-English rules (no code, no API key needed). IntentLock compiles them instantly into structured Policy IR (`intentlock.policy.yaml`) and automatic HTTP tests, with inline numeric limits (`₹10,000`, `50 rows`, `5 tries`).
2. **Test & Fix (`2. Test & Fix`)** — Hit **`1. Scan App Now`** against our built-in vulnerable FinTech demo app (**NovaPay**). Watch it uncover **15 real security bugs (31% safe)**. Click **`Turn On Protection & Re-Scan`** → flips live to **100% safe (0 bugs, 0 false positives)** with a SHA-256 Proof ID and expandable HTTP proof.
3. **Try Attacks (`3. Try Attacks`)** — Flip the **`OFF | Watch | ON`** switch and click 8 live buttons (cross-company invoice spy, ₹50,000 refund, leaked passwords, SSRF cloud attack, **7x brute-force login burst**, 120-row bulk export, admin self-promotion, and normal user safety check) for instant one-sentence verdicts.
4. **Under the Hood (For Developers & Judges)** — Inspect **`intentlock.policy.yaml`**, scan Python FastAPI / OpenAPI source code via real **AST analysis**, download CI/CD files (`pytest` suite, patch diff, GitHub Action YAML, Markdown Proof Report), or test an external staging URL.

---

## Architecture

```text
Plain-English Rules
        │
        ▼
  Deterministic Intent Compiler (offline-ready, 22/22 edge tests passing)
        │
        ▼
  Typed Policy IR (JSON + intentlock.policy.yaml)
        │
   ┌────┼───────────────────────────────┐
   ▼    ▼                               ▼
AST    Dynamic HTTP Verifier       Runtime Middleware
Scan   (22 probes + SHA-256 hash)  (OFF / Watch / ON, <1 ms eval)
   │    │                               │
   └────┴───────────────────────────────┘
        ▼
  Pytest Suite + Patch Diff + GitHub Action + Proof Report
```

---

## Quick Start (Windows PowerShell)

```powershell
.\start.ps1
```

Open **http://127.0.0.1:8000** (API docs at `/docs`).
Click **`Pitch Tips`** in the top bar anytime for the built-in 20-second pitch script, 4-click demo checklist, and judge Q&A!

### Run Automated Backend Verification Suite
```powershell
python backend\tests\test_intentlock_core.py
```

Checks:
- `22/22` diverse judge-phrased natural-language sentences compiled accurately (zero fallbacks)
- NovaPay `OFF`: `31%` (`7/22`, `15` real violations) → `ON`: `100%` (`22/22`, `0` violations)
- 7x brute-force login burst: `OFF` all `200`, `Watch` flags `would_block`, `ON` returns `429`
- Admin PII exemption vs redaction for non-admins
- Dynamic refund cap (`₹5,000`) & default export limit (`10 rows`)
- Regular user unaffected by read-only viewer restrictions
- Static Python AST + custom OpenAPI JSON audit
- All 6 generated exports pass `yaml.safe_load`, `json.loads`, and `ast.parse`

---

## Verified Live Numbers (Built-in NovaPay Benchmark)

| Metric | Protection OFF | Protection ON |
|---|---|---|
| App Safety Score | **31%** | **100%** |
| Tests Passed | 7 / 22 | **22 / 22** |
| Real Bugs Found | 15 | **0** |
| False Positives (Normal Users) | — | **0** |
| Policy Evaluation Latency | — | **< 1 ms** (~0.2–0.5 ms) |
| Static AST Route Scan | 13 routes scanned · 11 missing auth · 6 critical | — |

---

## Project Structure

```text
D'3/
├── start.ps1                          # One-command launcher
├── PITCH_DECK_OUTLINE.md              # 10-slide CraftNCode deck outline + Q&A
├── backend/
│   ├── main.py                        # FastAPI control plane + burst endpoint + SPA host
│   ├── requirements.txt
│   ├── intentlock/
│   │   ├── models.py                  # Pydantic v2 Policy IR & API schemas
│   │   ├── compiler.py                # Deterministic NL -> Policy IR compiler + probe synthesis
│   │   ├── analyzer.py                # Python AST & OpenAPI route security analyzer
│   │   ├── verifier.py                # Dynamic HTTP verifier + SHA-256 proof certificate
│   │   ├── middleware.py              # OFF / Watch (Shadow) / ON (Enforce) middleware
│   │   ├── generators.py              # YAML, JSON, pytest, dynamic diff, GH Action, MD report
│   │   ├── presets.py                 # 4 curated natural-language rule packs
│   │   └── store.py                   # SQLite persistence
│   ├── target_app/
│   │   └── novapay.py                 # Built-in vulnerable SaaS demo target (NovaPay)
│   └── tests/
│       └── test_intentlock_core.py    # Comprehensive end-to-end backend test suite
└── frontend/
    └── src/
        ├── App.tsx                    # Clean 3-step stepper shell + Pitch Tips + Under the Hood
        └── components/
            ├── SimpleRulesView.tsx    # Step 1: Plain-English rules + inline limit tuning
            ├── SimpleTestFixView.tsx  # Step 2: Scan & Fix hero + Before/After proof bars
            ├── SimpleTryItView.tsx    # Step 3: 8 live attack buttons (incl. 7x login burst)
            ├── AdvancedView.tsx       # Under the Hood (YAML, AST Scan, Exports, External API)
            ├── CodeAuditView.tsx      # AST & OpenAPI Route Auth Matrix
            ├── ExportsView.tsx        # Copy/download CI/CD artifacts
            ├── PitchGuideModal.tsx    # Built-in 45-second pitch cheat sheet
            └── TargetModeToggle.tsx   # OFF / Watch / ON switch
```
