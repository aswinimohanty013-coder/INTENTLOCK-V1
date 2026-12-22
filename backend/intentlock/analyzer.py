"""Static AST & OpenAPI Route Security Analyzer for IntentLock."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Optional

from .models import PolicyDocument, RouteAuditItem, Severity

SENSITIVE_KEYWORDS = {
    "password_hash",
    "password",
    "ssn",
    "api_key",
    "secret",
    "card_number",
    "cvv",
    "tax_id",
}

AUTH_KEYWORDS = ("get_current_user", "require_auth", "current_user", "verify_token", "Depends(")
ROLE_KEYWORDS = ("role", "is_admin", "require_role", "require_admin", "403")
TENANT_KEYWORDS = ("tenant_id", "same_tenant", "owner_id", "user_id")
RATE_KEYWORDS = ("rate_limit", "limiter", "429", "throttle")
OUTBOUND_KEYWORDS = ("httpx.", "requests.", "urllib", "webhook", "outbound")


def analyze_python_source(
    source_code: str,
    file_path: str = "target_app/novapay.py",
    policy: Optional[PolicyDocument] = None,
) -> list[RouteAuditItem]:
    """Use Python's AST to inspect FastAPI/Flask route handlers for missing security invariants."""
    routes: list[RouteAuditItem] = []
    lines = source_code.splitlines()

    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return []

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        matched_decorators: list[tuple[str, str]] = []
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                attr = dec.func.attr.upper()
                if attr in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    route_path = "/"
                    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                        route_path = dec.args[0].value
                    matched_decorators.append((attr, route_path))
                elif attr == "ROUTE":
                    # Flask @app.route("/path", methods=["GET", "POST"]) / @bp.route(...)
                    route_path = "/"
                    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                        route_path = dec.args[0].value
                    flask_methods: list[str] = []
                    for kw in dec.keywords:
                        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                            for elt in kw.value.elts:
                                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                    flask_methods.append(elt.value.upper())
                    for m in (flask_methods or ["GET"]):
                        matched_decorators.append((m, route_path))

        if not matched_decorators:
            continue

        start = max(0, node.lineno - 1)
        end = min(len(lines), getattr(node, "end_lineno", node.lineno + 15))
        body_text = "\n".join(lines[start:end])
        lower_body = body_text.lower()

        auth_detected = any(k.lower() in lower_body for k in AUTH_KEYWORDS)
        # Exclude naive unauthenticated routes that only do `resolve_user_optional`
        if "optional" in lower_body and "401" not in lower_body and "require_auth" not in lower_body:
            auth_detected = False

        role_detected = any(k in lower_body for k in ("role !=", "role ==", "require_admin", "require_role"))
        tenant_detected = "tenant_id !=" in lower_body or "tenant_id ==" in lower_body
        rate_detected = any(k in lower_body for k in RATE_KEYWORDS)
        outbound_detected = any(k in lower_body for k in OUTBOUND_KEYWORDS)
        sensitive_hits = sorted(f for f in SENSITIVE_KEYWORDS if f in lower_body)

        for method, route_path in matched_decorators:
            findings: list[str] = []
            risk = Severity.LOW

            is_public = route_path in ("/health", "/auth/login") or route_path.startswith("/health")
            if not is_public and not auth_detected:
                findings.append("No mandatory authentication guard detected in route handler.")
                risk = Severity.HIGH

            if route_path.startswith("/admin") and not role_detected:
                findings.append("Administrative route lacks explicit role check (API5:2023).")
                risk = Severity.CRITICAL

            if "{invoice_id}" in route_path and not tenant_detected:
                findings.append("Object-level route lacks tenant ownership check — BOLA/IDOR risk (API1:2023).")
                risk = Severity.CRITICAL

            if "refund" in route_path and "max_amount" not in lower_body and "10000" not in lower_body:
                findings.append("Refund mutation lacks numeric upper-bound cap check (API6:2023).")
                risk = max(risk, Severity.HIGH, key=_sev_rank)

            if "exports" in route_path and "50" not in lower_body and "max_records" not in lower_body:
                findings.append("Export endpoint allows unbounded record extraction (API4:2023).")
                risk = max(risk, Severity.HIGH, key=_sev_rank)

            if route_path.startswith("/auth/login") and not rate_detected:
                findings.append("Login endpoint lacks brute-force rate limiting (API4:2023).")
                risk = max(risk, Severity.HIGH, key=_sev_rank)

            if "webhook" in route_path and "allowlist" not in lower_body:
                findings.append("Webhook endpoint accepts arbitrary destination URL — SSRF risk (API7:2023).")
                risk = Severity.CRITICAL

            if route_path.startswith("/users/me") and method == "PATCH" and "immutable" not in lower_body:
                findings.append("Profile PATCH accepts arbitrary keys — mass-assignment risk (API3:2023).")
                risk = Severity.CRITICAL

            if "payouts/approve" in route_path and "x-mfa" not in lower_body:
                findings.append("Sensitive payout approval lacks MFA step-up header verification.")
                risk = max(risk, Severity.HIGH, key=_sev_rank)

            if sensitive_hits:
                findings.append(f"Handler references sensitive field(s): {', '.join(sensitive_hits)}.")
                risk = max(risk, Severity.HIGH, key=_sev_rank)

            if not findings:
                findings.append("No structural policy violations flagged statically.")

            excerpt_lines = lines[start : min(end, start + 14)]
            routes.append(
                RouteAuditItem(
                    method=method,
                    path=route_path,
                    handler_name=node.name,
                    file_path=file_path,
                    line_number=node.lineno,
                    auth_guard_detected=auth_detected or is_public,
                    role_guard_detected=role_detected,
                    tenant_guard_detected=tenant_detected,
                    rate_limit_detected=rate_detected,
                    sensitive_fields_referenced=sensitive_hits,
                    outbound_call_detected=outbound_detected,
                    risk_level=risk,
                    findings=findings,
                    source_excerpt="\n".join(excerpt_lines),
                )
            )

    routes.sort(key=lambda r: (-_sev_rank(r.risk_level), r.path, r.method))
    return routes


def analyze_openapi_spec(spec: dict[str, Any], source_label: str = "openapi.json") -> list[RouteAuditItem]:
    routes: list[RouteAuditItem] = []
    paths = spec.get("paths", {})
    global_security = bool(spec.get("security"))
    for route_path, ops in paths.items():
        if not isinstance(ops, dict):
            continue
        for method, op in ops.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            if not isinstance(op, dict):
                continue
            has_sec = global_security or bool(op.get("security"))
            findings: list[str] = []
            risk = Severity.LOW
            if not has_sec and not route_path.startswith(("/health", "/auth")):
                findings.append("OpenAPI operation declares no security scheme.")
                risk = Severity.HIGH
            if "admin" in route_path.lower():
                findings.append("Privileged admin route — verify RBAC policy enforcement.")
                risk = max(risk, Severity.HIGH, key=_sev_rank)
            if "{" in route_path and "}" in route_path:
                findings.append("Parameterized object route — verify tenant/ownership isolation.")
                risk = max(risk, Severity.MEDIUM, key=_sev_rank)
            if not findings:
                findings.append("Basic OpenAPI schema security check passed.")
            routes.append(
                RouteAuditItem(
                    method=method.upper(),
                    path=route_path,
                    handler_name=op.get("operationId", f"{method}_{route_path}"),
                    file_path=source_label,
                    line_number=1,
                    auth_guard_detected=has_sec,
                    role_guard_detected="admin" not in route_path.lower(),
                    tenant_guard_detected="{" not in route_path,
                    rate_limit_detected=False,
                    risk_level=risk,
                    findings=findings,
                    source_excerpt=op.get("summary", op.get("description", "")),
                )
            )
    routes.sort(key=lambda r: (-_sev_rank(r.risk_level), r.path))
    return routes


def _sev_rank(sev: Severity) -> int:
    return {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}[sev]


def summarize_static_audit(routes: list[RouteAuditItem], policy: Optional[PolicyDocument] = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in routes:
        sev_counts[r.risk_level.value] += 1
    summary = {
        "total_routes": len(routes),
        "protected_routes": sum(1 for r in routes if r.auth_guard_detected),
        "unprotected_routes": sum(1 for r in routes if not r.auth_guard_detected),
        "sensitive_routes": sum(1 for r in routes if r.sensitive_fields_referenced),
        "ssrf_sinks": sum(1 for r in routes if r.outbound_call_detected),
        "severity_counts": sev_counts,
    }
    coverage: list[dict[str, Any]] = []
    if policy:
        for rule in policy.rules:
            coverage.append(
                {
                    "rule_id": rule.id,
                    "title": rule.title,
                    "category": rule.category.value,
                    "enabled": rule.enabled,
                    "probe_count": len(rule.probes),
                }
            )
    return summary, coverage


def audit_default_target(policy: Optional[PolicyDocument] = None) -> tuple[str, list[RouteAuditItem], dict[str, Any], list[dict[str, Any]]]:
    target_file = Path(__file__).resolve().parent.parent / "target_app" / "novapay.py"
    source = target_file.read_text(encoding="utf-8")
    routes = analyze_python_source(source, "backend/target_app/novapay.py", policy=policy)
    summary, coverage = summarize_static_audit(routes, policy=policy)
    return "backend/target_app/novapay.py", routes, summary, coverage
