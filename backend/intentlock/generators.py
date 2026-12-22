"""Export generators: Policy YAML/JSON, runnable pytest suite, FastAPI guard patch diff, GitHub Action CI YAML, and Proof Certificate Markdown."""

from __future__ import annotations

import json
from typing import Optional

from .compiler import policy_to_yaml
from .models import PolicyCategory, PolicyDocument, VerificationRun


def generate_pytest_suite(policy: PolicyDocument) -> str:
    lines = [
        '"""',
        f"Auto-generated IntentLock Security Regression Suite — Policy {policy.id}",
        f"Policy Name: {policy.name}",
        f"Generated from {len(policy.rules)} natural-language security requirement(s).",
        '"""',
        "import os",
        "import httpx",
        "import pytest",
        "",
        'BASE_URL = os.getenv("INTENTLOCK_TARGET_URL", "http://127.0.0.1:8000")',
        "TOKENS = {",
        '    "anonymous": None,',
        '    "alice": "tok-alice-tenant-a",',
        '    "bob": "tok-bob-tenant-b",',
        '    "support": "tok-support-a",',
        '    "viewer": "tok-viewer-a",',
        '    "admin": "tok-admin",',
        "}",
        "",
        "def _headers(persona: str, extra: dict | None = None) -> dict:",
        "    h = dict(extra or {})",
        "    tok = TOKENS.get(persona)",
        "    if tok:",
        '        h["Authorization"] = f"Bearer {tok}"',
        "    return h",
        "",
    ]
    for rule in policy.rules:
        if not rule.enabled:
            continue
        lines.append(f"# Intent: {rule.intent_text}")
        for p in rule.probes:
            fn = p.id.lower().replace("-", "_")
            lines.append(f"def test_{fn}():")
            lines.append(f'    """{p.title}"""')
            lines.append(f'    with httpx.Client(base_url=BASE_URL, timeout=8.0) as client:')
            body_repr = repr(p.body) if p.body is not None else "None"
            hdr_repr = repr(p.headers or {})
            if p.repeat > 1:
                lines.append(f"        statuses = []")
                lines.append(f"        for _ in range({p.repeat}):")
                lines.append(
                    f'            r = client.request("{p.method}", "{p.path}", headers=_headers("{p.persona}", {hdr_repr}), json={body_repr})'
                )
                lines.append(f"            statuses.append(r.status_code)")
                lines.append(f"        assert 429 in statuses, f'Expected HTTP 429 rate limit, got {{statuses}}'")
            else:
                lines.append(
                    f'        r = client.request("{p.method}", "{p.path}", headers=_headers("{p.persona}", {hdr_repr}), json={body_repr})'
                )
                if p.check_type == "allow_status":
                    lines.append("        assert 200 <= r.status_code < 300, r.text")
                elif p.check_type == "pii_absence":
                    fields = rule.conditions.forbidden_fields or ["password_hash", "ssn", "api_key"]
                    lines.append(f"        text = r.text")
                    lines.append(f"        for field in {repr(fields)}:")
                    lines.append(f"            assert f'\"{{field}}\":' not in text, f'Leaked forbidden field {{field}}'")
                elif p.check_type == "export_limit":
                    cap = rule.conditions.max_records or 50
                    lines.append(f"        if r.status_code == 200:")
                    lines.append(f"            data = r.json()")
                    lines.append(f"            assert data.get('returned_count', len(data.get('records', []))) <= {cap}")
                elif p.check_type == "cors_check":
                    lines.append('        assert r.headers.get("access-control-allow-origin") != "*"')
                else:
                    lines.append("        assert r.status_code in (401, 403), f'Expected block (401/403), got {r.status_code}: {r.text}'")
            lines.append("")
    return "\n".join(lines)


def generate_patch_diff(policy: PolicyDocument) -> str:
    cats = {r.category for r in policy.rules if r.enabled}
    chunks = [
        "diff --git a/backend/main.py b/backend/main.py",
        "--- a/backend/main.py",
        "+++ b/backend/main.py",
        "@@ -18,6 +18,9 @@ app = FastAPI(title='NovaPay API')",
        "+from intentlock.middleware import IntentLockMiddleware",
        "+# Load compiled intentlock.policy.yaml and enforce invariants at the edge",
        "+app.add_middleware(IntentLockMiddleware, policy_file='intentlock.policy.yaml', mode='enforce')",
        "",
    ]
    if PolicyCategory.TENANT_ISOLATION in cats:
        chunks.extend(
            [
                "diff --git a/backend/target_app/novapay.py b/backend/target_app/novapay.py",
                "--- a/backend/target_app/novapay.py",
                "+++ b/backend/target_app/novapay.py",
                "@@ -112,3 +112,6 @@ async def get_invoice(invoice_id: str, user=Depends(current_user)):",
                "     invoice = INVOICES.get(invoice_id)",
                "+    if user['role'] != 'admin' and invoice['tenant_id'] != user['tenant_id']:",
                "+        raise HTTPException(status_code=403, detail='Cross-tenant access denied by IntentLock')",
                "     return invoice",
                "",
            ]
        )
    if PolicyCategory.NUMERIC_LIMIT in cats:
        rule = next((r for r in policy.rules if r.category == PolicyCategory.NUMERIC_LIMIT and r.enabled), None)
        cap = int(rule.conditions.max_amount) if rule and rule.conditions.max_amount else 10000
        chunks.extend(
            [
                "@@ -134,3 +137,6 @@ async def refund_invoice(invoice_id: str, payload: RefundBody, user=Depends(current_user)):",
                f"+    if user['role'] != 'admin' and payload.amount > {cap}:",
                f"+        raise HTTPException(status_code=403, detail='Refund exceeds policy cap ({cap})')",
                "     return {'status': 'refunded', 'amount': payload.amount}",
                "",
            ]
        )
    if PolicyCategory.MASS_ASSIGNMENT in cats:
        ma_rule = next((r for r in policy.rules if r.category == PolicyCategory.MASS_ASSIGNMENT and r.enabled), None)
        imm = ma_rule.conditions.immutable_fields if ma_rule and ma_rule.conditions.immutable_fields else ["role", "is_admin", "tenant_id"]
        chunks.extend(
            [
                "@@ -181,4 +187,6 @@ async def update_me(payload: dict, user=Depends(current_user)):",
                "-    user.update(payload)",
                "+    ALLOWED_KEYS = {'display_name'}",
                f"+    if any(k in {set(imm)!r} for k in payload):",
                "+        raise HTTPException(status_code=403, detail='Immutable field mutation denied')",
                "+    user.update({k: v for k, v in payload.items() if k in ALLOWED_KEYS})",
                "",
            ]
        )
    if PolicyCategory.EXPORT_LIMIT in cats:
        ex_rule = next((r for r in policy.rules if r.category == PolicyCategory.EXPORT_LIMIT and r.enabled), None)
        cap = ex_rule.conditions.max_records if ex_rule and ex_rule.conditions.max_records else 50
        chunks.extend(
            [
                "@@ -194,2 +202,4 @@ async def export_invoices(limit: int = 20):",
                f"+    if limit > {cap}:",
                f"+        raise HTTPException(status_code=403, detail='Export limit exceeds {cap} records')",
                "     return {'returned_count': limit, 'records': records}",
                "",
            ]
        )
    if PolicyCategory.OUTBOUND_ALLOWLIST in cats:
        ssrf_rule = next((r for r in policy.rules if r.category == PolicyCategory.OUTBOUND_ALLOWLIST and r.enabled), None)
        domains = ssrf_rule.conditions.allowed_domains if ssrf_rule and ssrf_rule.conditions.allowed_domains else ["hooks.novapay.io", "api.stripe.com"]
        chunks.extend(
            [
                "@@ -208,2 +218,5 @@ async def test_webhook(url: str):",
                f"+    ALLOWED_DOMAINS = {set(domains)!r}",
                "+    validate_outbound_url(url, ALLOWED_DOMAINS)  # Blocks private/metadata IPs",
                "     return {'dispatched': True, 'target_url': url}",
                "",
            ]
        )
    if PolicyCategory.RATE_LIMIT in cats:
        rl_rule = next((r for r in policy.rules if r.category == PolicyCategory.RATE_LIMIT and r.enabled), None)
        max_req = rl_rule.conditions.max_requests if rl_rule and rl_rule.conditions.max_requests else 5
        win = rl_rule.conditions.window_seconds if rl_rule and rl_rule.conditions.window_seconds else 60
        chunks.extend(
            [
                "@@ -100,2 +104,4 @@ async def login(request: Request):",
                f"+    enforce_rate_limit(request, max_requests={max_req}, window_seconds={win})",
                "     return authenticate_user(request)",
                "",
            ]
        )
    return "\n".join(chunks)


def generate_github_action(policy: PolicyDocument) -> str:
    return f"""name: IntentLock Security Policy Gate

on:
  pull_request:
    branches: [main, develop]
  push:
    branches: [main]

jobs:
  intentlock-verify:
    name: Verify Policy {policy.id}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install IntentLock & test dependencies
        run: pip install -r backend/requirements.txt pytest
      - name: Run IntentLock Policy Verification
        env:
          INTENTLOCK_POLICY: intentlock.policy.yaml
        run: |
          python -m pytest test_intentlock_generated.py -v
"""


def generate_markdown_report(
    policy: PolicyDocument,
    latest_run: Optional[VerificationRun] = None,
    baseline_run: Optional[VerificationRun] = None,
) -> str:
    lines = [
        f"# IntentLock Security Verification Report",
        "",
        f"- **Policy:** {policy.name} (`{policy.id}`)",
        f"- **Target Application:** {policy.target_app}",
        f"- **Compiled Rules:** {len(policy.rules)} ({sum(1 for r in policy.rules if r.enabled)} enabled)",
        "",
    ]
    if latest_run:
        lines.extend(
            [
                "## Verification Proof Summary",
                "",
                f"| Metric | Value |",
                f"|---|---|",
                f"| Run ID | `{latest_run.run_id}` |",
                f"| Enforcement Mode | `{latest_run.enforcement_mode.value.upper()}` |",
                f"| Security Posture Score | **{latest_run.score}%** |",
                f"| Passed Probes | {latest_run.passed} / {latest_run.total_probes} |",
                f"| Violations | {latest_run.failed} |",
                f"| Proof Certificate Hash | `{latest_run.proof_hash}` |",
                "",
            ]
        )
        if baseline_run and baseline_run.run_id != latest_run.run_id:
            delta = latest_run.score - baseline_run.score
            sign = "+" if delta >= 0 else ""
            lines.extend(
                [
                    "### Before / After Enforcement Delta",
                    "",
                    f"- **Baseline ({baseline_run.enforcement_mode.value.upper()}):** {baseline_run.score}% ({baseline_run.failed} violation(s))",
                    f"- **Current ({latest_run.enforcement_mode.value.upper()}):** {latest_run.score}% ({latest_run.failed} violation(s))",
                    f"- **Posture Improvement:** **{sign}{delta}%**",
                    "",
                ]
            )
        lines.append("## Detailed Probe Findings")
        lines.append("")
        for r in latest_run.results:
            badge = "PASS" if r.status == "pass" else "VIOLATION"
            lines.append(f"### [{badge}] {r.title} (`{r.probe_id}`)")
            lines.append(f"- **Rule:** `{r.rule_id}` ({r.owasp_ref}, {r.severity.value.upper()})")
            lines.append(f"- **Persona:** `{r.persona}` | **Expected:** {r.expected} | **Actual:** {r.actual}")
            lines.append(f"- **Explanation:** {r.explanation}")
            if r.status != "pass":
                lines.append(f"- **Remediation:** {r.remediation}")
            lines.append("")
    else:
        lines.append("_No verification run executed yet._")
    return "\n".join(lines)


def build_all_exports(
    policy: PolicyDocument,
    latest_run: Optional[VerificationRun] = None,
    baseline_run: Optional[VerificationRun] = None,
) -> dict[str, dict[str, str]]:
    return {
        "policy_yaml": {
            "filename": "intentlock.policy.yaml",
            "language": "yaml",
            "content": policy_to_yaml(policy),
        },
        "policy_json": {
            "filename": "intentlock.policy.json",
            "language": "json",
            "content": json.dumps(policy.model_dump(), indent=2),
        },
        "pytest_suite": {
            "filename": "test_intentlock_generated.py",
            "language": "python",
            "content": generate_pytest_suite(policy),
        },
        "patch_diff": {
            "filename": "intentlock-guard.diff",
            "language": "diff",
            "content": generate_patch_diff(policy),
        },
        "github_action": {
            "filename": ".github/workflows/intentlock.yml",
            "language": "yaml",
            "content": generate_github_action(policy),
        },
        "audit_report": {
            "filename": "INTENTLOCK_AUDIT_REPORT.md",
            "language": "markdown",
            "content": generate_markdown_report(policy, latest_run, baseline_run),
        },
    }
