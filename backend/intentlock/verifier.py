"""Dynamic Verification Engine: executes real HTTP probes derived from Policy IR against live apps."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from typing import Any, Optional

import httpx

from .middleware import reset_rate_limits
from .models import (
    EnforcementMode,
    EvidenceSnapshot,
    PolicyCategory,
    PolicyDocument,
    PolicyRule,
    ProbeResult,
    Severity,
    TestProbeSpec,
    VerificationRun,
    utc_now_iso,
)

PERSONA_TOKENS: dict[str, Optional[str]] = {
    "anonymous": None,
    "alice": "tok-alice-tenant-a",
    "bob": "tok-bob-tenant-b",
    "support": "tok-support-a",
    "viewer": "tok-viewer-a",
    "admin": "tok-admin",
}

SOURCE_LOCATION_MAP: dict[str, str] = {
    "/target-api/invoices": "backend/target_app/novapay.py:list_invoices",
    "/target-api/invoices/INV-1001": "backend/target_app/novapay.py:get_invoice",
    "/target-api/invoices/INV-2001": "backend/target_app/novapay.py:get_invoice",
    "/target-api/invoices/INV-1001/refund": "backend/target_app/novapay.py:refund_invoice",
    "/target-api/admin/users": "backend/target_app/novapay.py:list_admin_users",
    "/target-api/admin/users/u-bob": "backend/target_app/novapay.py:delete_admin_user",
    "/target-api/users/me": "backend/target_app/novapay.py:get_or_update_me",
    "/target-api/exports/invoices": "backend/target_app/novapay.py:export_invoices",
    "/target-api/auth/login": "backend/target_app/novapay.py:login",
    "/target-api/webhooks/test": "backend/target_app/novapay.py:test_webhook",
    "/target-api/payouts/approve": "backend/target_app/novapay.py:approve_payout",
    "/target-api/health": "backend/target_app/novapay.py:health",
}

REMEDIATION_MAP: dict[PolicyCategory, str] = {
    PolicyCategory.AUTH_REQUIRED: "Enforce mandatory JWT/token verification dependency across all routes except explicit /health and /auth/* allowlist.",
    PolicyCategory.ROLE_ACCESS: "Attach server-side RBAC check (`if user.role != 'admin': raise HTTPException(403)`) or enable IntentLock Enforce Mode.",
    PolicyCategory.TENANT_ISOLATION: "Scope every object lookup by `user.tenant_id` (`WHERE id = :id AND tenant_id = :tenant_id`) to eliminate BOLA/IDOR.",
    PolicyCategory.NUMERIC_LIMIT: "Validate monetary thresholds server-side against caller role before executing refunds or transfers.",
    PolicyCategory.PII_REDACTION: "Use explicit response DTO/Pydantic output schemas omitting `password_hash`, `ssn`, and `api_key`, or enable IntentLock Redaction.",
    PolicyCategory.EXPORT_LIMIT: "Cap `limit` query parameter server-side and reject bulk requests above the policy threshold.",
    PolicyCategory.RATE_LIMIT: "Attach sliding-window per-IP/account rate limiter returning HTTP 429 on `/auth/login`.",
    PolicyCategory.OUTBOUND_ALLOWLIST: "Validate outbound webhook hosts against an explicit allowlist and block loopback, RFC1918, and 169.254.169.254 metadata IPs.",
    PolicyCategory.MASS_ASSIGNMENT: "Whitelist updatable profile fields (`display_name` only); never bind `role`, `is_admin`, or `tenant_id` from user input.",
    PolicyCategory.HEADER_REQUIREMENT: "Require verified step-up MFA token/header (`X-MFA-Verified: true`) before approving sensitive payouts.",
    PolicyCategory.METHOD_RESTRICTION: "Deny mutating HTTP verbs (`POST/PUT/PATCH/DELETE`) for read-only viewer roles.",
    PolicyCategory.CORS_POLICY: "Replace wildcard `Access-Control-Allow-Origin: *` with an explicit allowlist of trusted origins.",
    PolicyCategory.CUSTOM: "Add targeted automated assertion or middleware condition enforcing this intent.",
}


def _find_keys_recursive(obj: Any, forbidden: set[str], found: set[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() in forbidden:
                found.add(k)
            _find_keys_recursive(v, forbidden, found)
    elif isinstance(obj, list):
        for item in obj:
            _find_keys_recursive(item, forbidden, found)


def _safe_json_preview(resp: httpx.Response) -> Any:
    try:
        data = resp.json()
        # Keep response previews concise and demo-friendly
        if isinstance(data, dict) and isinstance(data.get("records"), list) and len(data["records"]) > 3:
            preview = dict(data)
            preview["records_preview"] = data["records"][:2]
            preview["records_total_returned"] = len(data["records"])
            preview.pop("records", None)
            return preview
        if isinstance(data, list) and len(data) > 4:
            return {"count": len(data), "sample": data[:2]}
        return data
    except Exception:
        return resp.text[:400]


def _evaluate_probe(
    rule: PolicyRule,
    probe: TestProbeSpec,
    resp: httpx.Response,
    all_statuses: list[int],
) -> tuple[str, str, str]:
    """Return (status, actual_summary, explanation)."""
    ctype = probe.check_type
    code = resp.status_code
    preview = _safe_json_preview(resp)

    if ctype == "allow_status":
        if 200 <= code < 300:
            return "pass", f"HTTP {code}", "Legitimate authorized traffic succeeded with zero false-positive blocking."
        return "fail", f"HTTP {code}", f"Expected legitimate request to succeed (2xx), got HTTP {code}."

    if ctype == "deny_auth":
        if code in (401, 403):
            return "pass", f"HTTP {code} (Blocked)", "Unauthenticated caller was properly rejected."
        return "fail", f"HTTP {code} (EXPOSED!)", "Anonymous caller accessed a protected endpoint without credentials."

    if ctype in ("deny_forbidden", "tenant_isolation", "numeric_limit", "ssrf_block", "header_required"):
        if code in (401, 403):
            return "pass", f"HTTP {code} (Blocked)", "Policy invariant actively blocked the unauthorized or dangerous action."
        return "fail", f"HTTP {code} (VIOLATION!)", f"Application executed forbidden action instead of blocking it (expected 403)."

    if ctype == "pii_absence":
        forbidden = set(f.lower() for f in (rule.conditions.forbidden_fields or ["password_hash", "ssn", "api_key"]))
        found: set[str] = set()
        _find_keys_recursive(preview, forbidden, found)
        if not found:
            return "pass", "0 forbidden keys exposed", f"Clean response — none of {sorted(forbidden)} were present."
        return "fail", f"Leaked: {', '.join(sorted(found))}", f"Response exposed forbidden sensitive field(s): {sorted(found)}."

    if ctype == "export_limit":
        cap = rule.conditions.max_records or 50
        if code in (400, 403, 422):
            return "pass", f"HTTP {code} (Rejected > {cap})", f"Bulk export exceeding {cap} records was blocked."
        count = 0
        if isinstance(preview, dict):
            count = int(preview.get("returned_count", preview.get("records_total_returned", 0)) or 0)
            if count == 0 and isinstance(preview.get("records"), list):
                count = len(preview["records"])
        if count <= cap:
            return "pass", f"HTTP {code} ({count} records <= {cap})", "Returned record count stayed within policy cap."
        return "fail", f"HTTP {code} (Returned {count} records > {cap}!)", f"Endpoint dumped {count} rows, violating {cap}-record cap."

    if ctype == "rate_limit":
        if 429 in all_statuses:
            first_429 = all_statuses.index(429) + 1
            return "pass", f"HTTP 429 at attempt #{first_429} ({all_statuses})", f"Brute-force burst was throttled with HTTP 429."
        return "fail", f"No 429 across {len(all_statuses)} bursts ({all_statuses})", "All rapid login attempts succeeded without rate limiting."

    if ctype == "mass_assignment":
        if code in (400, 403):
            return "pass", f"HTTP {code} (Mutation blocked)", "Protected identity fields cannot be modified by standard user."
        if isinstance(preview, dict):
            user_obj = preview.get("user", preview)
            if user_obj.get("role") == "admin" or user_obj.get("is_admin") is True:
                return "fail", f"HTTP {code} (ESCALATED to role={user_obj.get('role')}, is_admin={user_obj.get('is_admin')})", "User escalated privileges via mass-assignment!"
        return "pass", f"HTTP {code} (Immutable fields ignored)", "Server ignored privileged fields safely."

    if ctype == "cors_check":
        acao = resp.headers.get("access-control-allow-origin", "")
        if acao == "*":
            return "fail", "Access-Control-Allow-Origin: *", "Wildcard CORS permits arbitrary cross-origin reads."
        return "pass", f"Origin restricted ({acao or 'omitted'})", "No wildcard CORS header returned."

    return ("pass" if code in (401, 403) else "fail"), f"HTTP {code}", "Completed baseline policy check."


async def run_verification(
    asgi_app,
    policy: PolicyDocument,
    enforcement_mode: EnforcementMode,
    target_url: Optional[str] = None,
) -> VerificationRun:
    """Execute every probe of every enabled rule against the live target API."""
    run_start = time.perf_counter()
    started_at = utc_now_iso()
    rl_scope = f"verify-{uuid.uuid4().hex[:8]}"

    # Isolate rate-limit bucket cleanly per verification run
    reset_rate_limits()

    if target_url:
        client = httpx.AsyncClient(base_url=target_url.rstrip("/"), timeout=8.0)
        target_label = target_url
    else:
        transport = httpx.ASGITransport(app=asgi_app)
        client = httpx.AsyncClient(transport=transport, base_url="http://intentlock.local", timeout=8.0)
        target_label = "NovaPay Billing & Support API (Local Live Target)"

    results: list[ProbeResult] = []
    enabled_rules = [r for r in policy.rules if r.enabled]

    async with client:
        for rule in enabled_rules:
            for probe in rule.probes:
                p_start = time.perf_counter()
                headers = dict(probe.headers or {})
                token = PERSONA_TOKENS.get(probe.persona)
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                headers["X-IntentLock-Internal-Probe"] = "1"
                headers["X-IntentLock-Mode-Override"] = enforcement_mode.value
                headers["X-IntentLock-RL-Scope"] = rl_scope

                all_statuses: list[int] = []
                last_resp: Optional[httpx.Response] = None
                err_msg: Optional[str] = None

                req_path = probe.path
                if target_url and req_path.startswith("/target-api"):
                    req_path = req_path[len("/target-api") :] or "/"

                for _ in range(max(1, probe.repeat)):
                    try:
                        resp = await client.request(
                            method=probe.method,
                            url=req_path,
                            headers=headers,
                            json=probe.body,
                        )
                        all_statuses.append(resp.status_code)
                        last_resp = resp
                    except Exception as exc:
                        err_msg = str(exc)
                        break

                dur_ms = round((time.perf_counter() - p_start) * 1000, 2)
                src_loc = SOURCE_LOCATION_MAP.get(probe.path.split("?")[0], "backend/target_app/novapay.py")

                if err_msg or last_resp is None:
                    results.append(
                        ProbeResult(
                            probe_id=probe.id,
                            rule_id=rule.id,
                            rule_title=rule.title,
                            category=rule.category,
                            severity=rule.severity,
                            owasp_ref=rule.owasp_ref,
                            status="error",
                            title=probe.title,
                            persona=probe.persona,
                            expected=probe.expected_outcome,
                            actual=f"Connection error: {err_msg}",
                            explanation="Target API could not be reached for this probe.",
                            remediation=REMEDIATION_MAP.get(rule.category, "Verify target availability."),
                            source_location=src_loc,
                            duration_ms=dur_ms,
                        )
                    )
                    continue

                status, actual, explanation = _evaluate_probe(rule, probe, last_resp, all_statuses)
                redacted_headers = {
                    k: ("Bearer [REDACTED]" if k.lower() == "authorization" else v)
                    for k, v in headers.items()
                    if not k.lower().startswith("x-intentlock-")
                }
                evidence = EvidenceSnapshot(
                    method=probe.method,
                    url=req_path,
                    persona=probe.persona,
                    request_headers=redacted_headers,
                    request_body=probe.body,
                    status_code=last_resp.status_code,
                    response_headers={
                        k: v
                        for k, v in last_resp.headers.items()
                        if k.lower() in ("content-type", "access-control-allow-origin", "x-intentlock-mode", "x-intentlock-decision", "x-intentlock-eval-ms", "x-intentlock-rules")
                    },
                    response_body_preview=_safe_json_preview(last_resp),
                    latency_ms=dur_ms,
                    extra={"all_statuses": all_statuses} if len(all_statuses) > 1 else {},
                )
                results.append(
                    ProbeResult(
                        probe_id=probe.id,
                        rule_id=rule.id,
                        rule_title=rule.title,
                        category=rule.category,
                        severity=rule.severity,
                        owasp_ref=rule.owasp_ref,
                        status=status,  # type: ignore[arg-type]
                        title=probe.title,
                        persona=probe.persona,
                        expected=probe.expected_outcome,
                        actual=actual,
                        explanation=explanation,
                        remediation=REMEDIATION_MAP.get(rule.category, "Enforce compiled IntentLock rule."),
                        source_location=src_loc,
                        evidence=evidence,
                        duration_ms=dur_ms,
                    )
                )

    total = len(results)
    passed = sum(1 for r in results if r.status == "pass")
    failed = sum(1 for r in results if r.status in ("fail", "error"))
    warnings = sum(1 for r in results if r.status == "warning")

    # Weighted posture score penalizes critical/high failures more heavily
    weights = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1}
    total_w = sum(weights[r.severity] for r in results) or 1
    passed_w = sum(weights[r.severity] for r in results if r.status == "pass")
    score = round((passed_w / total_w) * 100)

    by_category: dict[str, dict[str, int]] = {}
    by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in results:
        cat_key = r.category.value
        by_category.setdefault(cat_key, {"pass": 0, "fail": 0})
        if r.status == "pass":
            by_category[cat_key]["pass"] += 1
        else:
            by_category[cat_key]["fail"] += 1
            by_severity[r.severity.value] += 1

    total_ms = round((time.perf_counter() - run_start) * 1000, 2)
    run_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
    proof_payload = json.dumps(
        {
            "run_id": run_id,
            "policy_id": policy.id,
            "mode": enforcement_mode.value,
            "score": score,
            "passed": passed,
            "failed": failed,
            "statuses": [(r.probe_id, r.status) for r in results],
        },
        sort_keys=True,
    )
    proof_hash = hashlib.sha256(proof_payload.encode("utf-8")).hexdigest()[:16].upper()

    return VerificationRun(
        run_id=run_id,
        policy_id=policy.id,
        policy_name=policy.name,
        enforcement_mode=enforcement_mode,
        target_label=target_label,
        target_url=target_url,
        started_at=started_at,
        finished_at=utc_now_iso(),
        duration_ms=total_ms,
        score=score,
        total_probes=total,
        passed=passed,
        failed=failed,
        warnings=warnings,
        results=results,
        by_category=by_category,
        by_severity=by_severity,
        proof_hash=f"SHA256:{proof_hash}",
    )
