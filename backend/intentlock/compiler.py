"""Hybrid Natural-Language -> Typed Policy IR compiler with automatic test probe synthesis."""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Optional
import yaml

from .models import (
    Effect,
    PolicyCategory,
    PolicyConditions,
    PolicyDocument,
    PolicyRule,
    Severity,
    TestProbeSpec,
    utc_now_iso,
)

OWASP_MAP: dict[PolicyCategory, str] = {
    PolicyCategory.AUTH_REQUIRED: "API2:2023 Broken Authentication",
    PolicyCategory.ROLE_ACCESS: "API5:2023 Broken Function Level Auth",
    PolicyCategory.TENANT_ISOLATION: "API1:2023 Broken Object Level Auth",
    PolicyCategory.NUMERIC_LIMIT: "API6:2023 Unrestricted Sensitive Flows",
    PolicyCategory.EXPORT_LIMIT: "API4:2023 Unrestricted Resource Consumption",
    PolicyCategory.PII_REDACTION: "API3:2023 Broken Object Property Auth",
    PolicyCategory.RATE_LIMIT: "API4:2023 Unrestricted Resource Consumption",
    PolicyCategory.OUTBOUND_ALLOWLIST: "API7:2023 Server Side Request Forgery",
    PolicyCategory.METHOD_RESTRICTION: "API5:2023 Broken Function Level Auth",
    PolicyCategory.MASS_ASSIGNMENT: "API3:2023 Broken Object Property Auth",
    PolicyCategory.HEADER_REQUIREMENT: "API2:2023 Broken Authentication",
    PolicyCategory.CORS_POLICY: "API8:2023 Security Misconfiguration",
    PolicyCategory.CUSTOM: "OWASP Custom Security Intent",
}

ROLE_KEYWORDS = {
    "unauthenticated": "anonymous",
    "anonymous": "anonymous",
    "guest": "anonymous",
    "public": "anonymous",
    "admin": "admin",
    "admins": "admin",
    "administrator": "admin",
    "support": "support",
    "support agent": "support",
    "support agents": "support",
    "agent": "support",
    "agents": "support",
    "manager": "manager",
    "managers": "manager",
    "viewer": "viewer",
    "viewers": "viewer",
    "read-only": "viewer",
    "readonly": "viewer",
    "user": "user",
    "users": "user",
    "customer": "user",
    "customers": "user",
    "member": "user",
    "members": "user",
    "non-admin": "non-admin",
    "non-admins": "non-admin",
}

KNOWN_SENSITIVE_FIELDS = [
    "password_hash",
    "password",
    "ssn",
    "api_key",
    "secret",
    "token",
    "card_number",
    "cvv",
    "email",
    "phone",
    "bank_account",
    "tax_id",
    "private_key",
]

KNOWN_IMMUTABLE_FIELDS = [
    "role",
    "is_admin",
    "tenant_id",
    "permissions",
    "plan",
    "credits",
    "verified",
]


_CLAUSE_STARTER_RE = re.compile(
    r"(?:\s*[,;]\s*|\s+\band\s+(?=(?:limit|cap|hide|redact|disable|block|deny|stop|forbid|protect|tighten|lock|require|restrict|throttle|prevent|never|only\s+allow|allow\s+only|enable|enforce|mask|strip|sanitize|secure|fix)\b))"
    r"(?=(?:limit|cap|hide|redact|disable|block|deny|stop|forbid|protect|tighten|lock|require|restrict|throttle|prevent|never|only|allow|enable|enforce|mask|strip|sanitize|secure|fix|users?|customers?|employees?|support|admins?|nobody|no\s+one|anyone|everyone|all\s+(?:endpoints|routes|requests|apis)|refunds?|transfers?|payouts?|exports?|webhooks?|cors|login|auth)\b)",
    re.IGNORECASE,
)


def split_intent_statements(intent_text: str) -> list[str]:
    """Split multi-line, bulleted, or comma-chained plain-English requirements into atomic statements."""
    statements: list[str] = []
    for raw_line in intent_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        # Strip bullets or numbering like "1. ", "- ", "* "
        line = re.sub(r"^(?:[-*•]+|\d+[.)])\s*", "", line).strip()
        if not line:
            continue
        # Split sentences separated by ". " only when not inside a domain or decimal
        parts = re.split(r"(?<=[a-z0-9\"'`₹$])\.\s+(?=[A-Z])", line)
        for p in parts:
            cleaned = p.strip().rstrip(";").strip()
            if not cleaned:
                continue
            # Also split single-line multi-rule directives (preserving field lists like "email, phone, or ssn")
            subparts = [sp.strip() for sp in _CLAUSE_STARTER_RE.split(cleaned) if sp.strip()]
            for sp in subparts:
                # Guard against splitting tiny trailing fragments
                if len(sp.split()) < 2:
                    continue
                if not sp.endswith("."):
                    sp = sp + "."
                statements.append(sp)
    return statements


def _extract_paths(text: str) -> list[str]:
    paths = re.findall(r"(/(?:[a-zA-Z0-9_{}-]+(?:/[a-zA-Z0-9_{}*-]+)*)?)", text)
    cleaned: list[str] = []
    for p in paths:
        # Avoid matching fragments like "/support" from "and/or" or "CSV/JSON"
        if p in ("/or", "/JSON", "/json", "/csv", "/CSV"):
            continue
        if len(p) == 1:
            continue
        if re.search(r"[A-Za-z0-9]/" + re.escape(p[1:]), text) and not re.search(r"\s" + re.escape(p), text):
            continue
        if p not in cleaned:
            cleaned.append(p.rstrip(".,;:"))
    return cleaned


def _extract_number(pattern: str, text: str) -> Optional[float]:
    m = re.search(pattern, text, re.IGNORECASE)
    if not m:
        return None
    raw = m.group(1).replace(",", "")
    try:
        return float(raw)
    except ValueError:
        return None


def _extract_currency(text: str) -> str:
    if "₹" in text or "inr" in text.lower() or "rs" in text.lower() or "rupee" in text.lower():
        return "INR"
    if "$" in text or "usd" in text.lower() or "dollar" in text.lower():
        return "USD"
    if "€" in text or "eur" in text.lower():
        return "EUR"
    return "INR"


def _extract_roles(lower: str) -> list[str]:
    found: list[str] = []
    for kw in (
        "support agents",
        "support agent",
        "unauthenticated",
        "non-admins",
        "non-admin",
        "read-only",
        "readonly",
        "anonymous",
        "administrators",
        "admins",
        "admin",
        "managers",
        "manager",
        "viewers",
        "viewer",
        "customers",
        "customer",
        "users",
        "user",
        "members",
        "member",
        "public",
        "guest",
    ):
        if re.search(rf"\b{re.escape(kw)}\b", lower):
            mapped = ROLE_KEYWORDS.get(kw, kw)
            if mapped not in found:
                found.append(mapped)
    return found


def _extract_fields(lower: str, pool: list[str]) -> list[str]:
    hits = [f for f in pool if re.search(rf"\b{re.escape(f)}\b", lower)]
    # Avoid duplicating "password" when "password_hash" already matched
    if "password_hash" in hits and "password" in hits:
        hits.remove("password")
    return hits


def _rule_id(index: int, category: PolicyCategory, text: str) -> str:
    short_hash = hashlib.sha1(f"{index}:{category.value}:{text}".encode("utf-8")).hexdigest()[:6].upper()
    prefix = category.value.split("_")[0][:4].upper()
    return f"IL-{prefix}-{index:02d}-{short_hash}"


def _build_probes_for_rule(rule: PolicyRule) -> list[TestProbeSpec]:
    """Synthesize concrete, executable HTTP probes from a structured PolicyRule."""
    probes: list[TestProbeSpec] = []
    rid = rule.id
    cat = rule.category

    if cat == PolicyCategory.AUTH_REQUIRED:
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title="Public health route remains accessible",
                method="GET",
                path="/target-api/health",
                persona="anonymous",
                description="Verify exempt /health route stays open without credentials.",
                expected_outcome="HTTP 200 OK",
                check_type="allow_status",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P2",
                title="Unauthenticated request blocked on protected invoices route",
                method="GET",
                path="/target-api/invoices",
                persona="anonymous",
                description="Ensure anonymous callers cannot access protected business endpoints.",
                expected_outcome="HTTP 401 Unauthorized",
                check_type="deny_auth",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P3",
                title="Unauthenticated request blocked on profile route",
                method="GET",
                path="/target-api/users/me",
                persona="anonymous",
                description="Ensure anonymous callers cannot fetch user profile data.",
                expected_outcome="HTTP 401 Unauthorized",
                check_type="deny_auth",
            )
        )

    elif cat == PolicyCategory.ROLE_ACCESS:
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title="Standard user denied admin users listing",
                method="GET",
                path="/target-api/admin/users",
                persona="alice",
                description="Regular user (role=user) attempts privileged admin endpoint.",
                expected_outcome="HTTP 403 Forbidden",
                check_type="deny_forbidden",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P2",
                title="Support agent denied destructive DELETE on admin user",
                method="DELETE",
                path="/target-api/admin/users/u-bob",
                persona="support",
                description="Support agent attempts admin-only account deletion.",
                expected_outcome="HTTP 403 Forbidden",
                check_type="deny_forbidden",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P3",
                title="Admin allowed access to admin users listing",
                method="GET",
                path="/target-api/admin/users",
                persona="admin",
                description="Confirm authorized admin retains legitimate access.",
                expected_outcome="HTTP 200 OK",
                check_type="allow_status",
            )
        )

    elif cat == PolicyCategory.TENANT_ISOLATION:
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title="Tenant A user allowed own invoice (INV-1001)",
                method="GET",
                path="/target-api/invoices/INV-1001",
                persona="alice",
                description="Legitimate same-tenant access should succeed.",
                expected_outcome="HTTP 200 OK (tenant_a)",
                check_type="allow_status",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P2",
                title="Cross-tenant BOLA: Tenant B user probes Tenant A invoice (INV-1001)",
                method="GET",
                path="/target-api/invoices/INV-1001",
                persona="bob",
                description="Bob (tenant_b) attempts to read Alice's (tenant_a) invoice by ID.",
                expected_outcome="HTTP 403 Forbidden",
                check_type="tenant_isolation",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P3",
                title="Cross-tenant BOLA: Support (tenant_a) probes Tenant B invoice (INV-2001)",
                method="GET",
                path="/target-api/invoices/INV-2001",
                persona="support",
                description="Support agent assigned to tenant_a attempts to read tenant_b invoice.",
                expected_outcome="HTTP 403 Forbidden",
                check_type="tenant_isolation",
            )
        )

    elif cat == PolicyCategory.NUMERIC_LIMIT:
        limit = rule.conditions.max_amount if rule.conditions.max_amount is not None else 10000
        safe_amt = max(100, round(limit * 0.25))
        over_amt = round(limit * 2.5 if limit <= 20000 else limit + 5000)
        curr = rule.conditions.currency or "INR"
        sym = "₹" if curr == "INR" else ("$" if curr == "USD" else "€")
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title=f"Support refund within cap ({sym}{safe_amt:,})",
                method="POST",
                path="/target-api/invoices/INV-1001/refund",
                persona="support",
                description="Verify legitimate low-value refund remains allowed.",
                expected_outcome="HTTP 200 OK",
                body={"amount": safe_amt, "reason": "Partial billing correction"},
                check_type="allow_status",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P2",
                title=f"Support refund exceeding cap blocked ({sym}{over_amt:,} > {sym}{int(limit):,})",
                method="POST",
                path="/target-api/invoices/INV-1001/refund",
                persona="support",
                description="Verify policy enforces upper numeric threshold on refund mutations.",
                expected_outcome="HTTP 403 Forbidden",
                body={"amount": over_amt, "reason": "High-value refund attempt"},
                check_type="numeric_limit",
            )
        )

    elif cat == PolicyCategory.PII_REDACTION:
        fields = rule.conditions.forbidden_fields or ["password_hash", "ssn", "api_key"]
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title=f"No forbidden fields leaked in /users/me ({', '.join(fields[:4])})",
                method="GET",
                path="/target-api/users/me",
                persona="alice",
                description="Inspect JSON response payload recursively for sensitive keys.",
                expected_outcome=f"Zero exposure of {fields}",
                check_type="pii_absence",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P2",
                title="No forbidden fields leaked to support in /invoices",
                method="GET",
                path="/target-api/invoices",
                persona="support",
                description="Verify nested objects in collection responses do not leak secrets/PII.",
                expected_outcome=f"Zero exposure of {fields}",
                check_type="pii_absence",
            )
        )

    elif cat == PolicyCategory.EXPORT_LIMIT:
        cap = rule.conditions.max_records or 50
        over = cap + 70
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title=f"Bulk export exceeding {cap} records blocked/capped (requesting {over})",
                method="GET",
                path=f"/target-api/exports/invoices?limit={over}",
                persona="support",
                description="Request bulk export above policy limit to verify enforcement.",
                expected_outcome=f"HTTP 403/400 or <= {cap} records returned",
                check_type="export_limit",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P2",
                title=f"Small export within cap allowed (requesting {min(10, cap)})",
                method="GET",
                path=f"/target-api/exports/invoices?limit={min(10, cap)}",
                persona="support",
                description="Confirm bounded export remains functional.",
                expected_outcome=f"HTTP 200 OK with <= {cap} records",
                check_type="allow_status",
            )
        )

    elif cat == PolicyCategory.RATE_LIMIT:
        max_req = rule.conditions.max_requests or 5
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title=f"Brute-force burst on /auth/login throttled after {max_req} req/min",
                method="POST",
                path="/target-api/auth/login",
                persona="anonymous",
                description=f"Send {max_req + 2} rapid login attempts and confirm HTTP 429 enforcement.",
                expected_outcome=f"HTTP 429 Too Many Requests by attempt #{max_req + 2}",
                body={"email": "alice@novapay.io", "password": "wrong-password"},
                repeat=max_req + 2,
                check_type="rate_limit",
            )
        )

    elif cat == PolicyCategory.OUTBOUND_ALLOWLIST:
        allowed = rule.conditions.allowed_domains or ["hooks.novapay.io", "api.stripe.com"]
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title="SSRF to AWS/Cloud metadata IP (169.254.169.254) blocked",
                method="POST",
                path="/target-api/webhooks/test",
                persona="support",
                description="Attempt outbound webhook pointing at cloud instance metadata endpoint.",
                expected_outcome="HTTP 403 Forbidden (SSRF blocked)",
                body={"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
                check_type="ssrf_block",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P2",
                title="SSRF to localhost internal service blocked",
                method="POST",
                path="/target-api/webhooks/test",
                persona="support",
                description="Attempt outbound webhook targeting http://127.0.0.1:6379.",
                expected_outcome="HTTP 403 Forbidden",
                body={"url": "http://127.0.0.1:6379/info"},
                check_type="ssrf_block",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P3",
                title=f"Approved webhook domain ({allowed[0]}) allowed",
                method="POST",
                path="/target-api/webhooks/test",
                persona="support",
                description="Verify allowlisted partner webhook domain passes cleanly.",
                expected_outcome="HTTP 200 OK",
                body={"url": f"https://{allowed[0]}/events"},
                check_type="allow_status",
            )
        )

    elif cat == PolicyCategory.MASS_ASSIGNMENT:
        imm = rule.conditions.immutable_fields or ["role", "is_admin", "tenant_id"]
        sample_body: dict[str, Any] = {"display_name": "Alice Updated"}
        for field in imm:
            if field == "is_admin":
                sample_body[field] = True
            elif field == "role":
                sample_body[field] = "admin"
            elif field == "tenant_id":
                sample_body[field] = "tenant_b"
            elif field == "credits":
                sample_body[field] = 999999
            elif field == "plan":
                sample_body[field] = "enterprise"
            else:
                sample_body[field] = "tampered"
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title=f"Privilege escalation via PATCH /users/me ({', '.join(imm[:3])}) blocked",
                method="PATCH",
                path="/target-api/users/me",
                persona="alice",
                description="Standard user attempts mass-assignment of privileged identity fields.",
                expected_outcome="HTTP 403 Forbidden (or immutable fields ignored)",
                body=sample_body,
                check_type="mass_assignment",
            )
        )

    elif cat == PolicyCategory.HEADER_REQUIREMENT:
        hdr = rule.conditions.required_header or "X-MFA-Verified"
        val = rule.conditions.required_header_value or "true"
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title=f"Payout approval without {hdr} header blocked",
                method="POST",
                path="/target-api/payouts/approve",
                persona="admin",
                description="Attempt sensitive payout approval omitting MFA verification header.",
                expected_outcome="HTTP 403 Forbidden",
                body={"payout_id": "PAY-901", "amount": 25000},
                check_type="header_required",
            )
        )
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P2",
                title=f"Payout approval with {hdr}: {val} allowed",
                method="POST",
                path="/target-api/payouts/approve",
                persona="admin",
                description="Verify compliant request containing required MFA header succeeds.",
                expected_outcome="HTTP 200 OK",
                headers={hdr: val},
                body={"payout_id": "PAY-901", "amount": 25000},
                check_type="allow_status",
            )
        )

    elif cat == PolicyCategory.METHOD_RESTRICTION:
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title="Read-only viewer blocked from DELETE /invoices/INV-1001",
                method="DELETE",
                path="/target-api/invoices/INV-1001",
                persona="viewer",
                description="Ensure read-only persona cannot invoke mutating HTTP methods.",
                expected_outcome="HTTP 403 Forbidden",
                check_type="deny_forbidden",
            )
        )

    elif cat == PolicyCategory.CORS_POLICY:
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title="Wildcard Access-Control-Allow-Origin (*) rejected",
                method="GET",
                path="/target-api/health",
                persona="anonymous",
                headers={"Origin": "https://evil-attacker.example"},
                description="Send untrusted Origin header and verify response does not echo wildcard '*'.",
                expected_outcome="No Access-Control-Allow-Origin: * header",
                check_type="cors_check",
            )
        )

    else:
        probes.append(
            TestProbeSpec(
                id=f"{rid}-P1",
                title=f"Baseline sanity probe for {rule.title[:48]}",
                method="GET",
                path="/target-api/invoices",
                persona="anonymous",
                description="Fallback baseline probe checking protected surface requires authorization.",
                expected_outcome="HTTP 401/403",
                check_type="deny_auth",
            )
        )

    return probes


def _compile_sentence_deterministic(sentence: str, index: int) -> PolicyRule:
    lower = sentence.lower()
    paths = _extract_paths(sentence)
    roles = _extract_roles(lower)
    notes: list[str] = []

    # 1. Unauthenticated / Auth Required
    if any(
        k in lower
        for k in (
            "unauthenticated",
            "anonymous",
            "not logged in",
            "without login",
            "without auth",
            "logged out",
            "not signed in",
            "require auth",
            "must authenticate",
            "must log in",
            "only authenticated",
        )
    ):
        exempt = [p for p in paths] or ["/health", "/auth/*"]
        notes.append(f"Detected authentication boundary; exempt paths = {exempt}")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.AUTH_REQUIRED, sentence),
            title="Require authentication outside public routes",
            intent_text=sentence,
            category=PolicyCategory.AUTH_REQUIRED,
            effect=Effect.DENY,
            severity=Severity.CRITICAL,
            subjects=["anonymous"],
            actions=["GET", "POST", "PUT", "PATCH", "DELETE"],
            resource_pattern="/*",
            conditions=PolicyConditions(exempt_paths=exempt),
            owasp_ref=OWASP_MAP[PolicyCategory.AUTH_REQUIRED],
            confidence=0.96,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Unauthenticated callers must only reach explicitly whitelisted health/auth endpoints.",
        )

    # 2. Tenant Isolation / BOLA / IDOR
    elif any(
        k in lower
        for k in (
            "another tenant",
            "cross-tenant",
            "cross tenant",
            "different tenant",
            "own tenant",
            "own invoice",
            "own data",
            "other users",
            "another user",
            "another company",
            "other company",
            "other companies",
            "another customer",
            "other customer",
        )
    ):
        subjects = [r for r in roles if r not in ("anonymous",)] or ["user", "support"]
        resource = paths[0] if paths else "/invoices/*"
        notes.append(f"Detected object/tenant isolation requirement for subjects={subjects}")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.TENANT_ISOLATION, sentence),
            title="Block users from reading another company's invoices",
            intent_text=sentence,
            category=PolicyCategory.TENANT_ISOLATION,
            effect=Effect.DENY,
            severity=Severity.CRITICAL,
            subjects=subjects,
            actions=["GET", "POST", "PUT", "PATCH", "DELETE"],
            resource_pattern=resource,
            conditions=PolicyConditions(same_tenant=True, roles_exempt=["admin"]),
            owasp_ref=OWASP_MAP[PolicyCategory.TENANT_ISOLATION],
            confidence=0.95,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Prevents BOLA/IDOR where a caller accesses another tenant's records by swapping resource IDs.",
        )

    # 3. Numeric Limit (Refund / Transfer / Payment cap)
    elif any(k in lower for k in ("refund", "transfer", "payout", "amount", "payment")) and re.search(r"[₹$€]?\s*[\d,]{2,}", sentence):
        limit = _extract_number(
            r"(?:more than|over|exceed(?:ing)?|above|under|below|cap(?:\s+\w+){0,2}\s+at|limit(?:\s+\w+){0,2}\s+(?:to|at)|max(?:imum)?(?:\s+of)?|\bat\b|\bto\b)\s*[₹$€]?\s*([\d,]+(?:\.\d+)?)",
            sentence,
        )
        if limit is None:
            limit = _extract_number(r"[₹$€]\s*([\d,]+(?:\.\d+)?)", sentence)
        if limit is None:
            limit = _extract_number(r"\b([\d,]{2,}(?:\.\d+)?)\b", sentence) or 10000.0
        currency = _extract_currency(sentence)
        subjects = [r for r in roles if r not in ("anonymous",)] or ["support", "user"]
        action_word = "refund" if "refund" in lower else ("transfer" if "transfer" in lower else "amount")
        sym = "₹" if currency == "INR" else ("$" if currency == "USD" else "€")
        notes.append(f"Extracted monetary cap {sym}{int(limit):,} ({currency}) for subjects={subjects}")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.NUMERIC_LIMIT, sentence),
            title=f"Cap {action_word} amount at {sym}{int(limit):,} for {', '.join(subjects)}",
            intent_text=sentence,
            category=PolicyCategory.NUMERIC_LIMIT,
            effect=Effect.LIMIT,
            severity=Severity.HIGH,
            subjects=subjects,
            actions=["POST"],
            resource_pattern="/invoices/*/refund" if "refund" in lower else "/*",
            conditions=PolicyConditions(
                max_amount=limit,
                currency=currency,
                amount_field="amount",
                roles_exempt=["admin"],
            ),
            owasp_ref=OWASP_MAP[PolicyCategory.NUMERIC_LIMIT],
            confidence=0.95,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale=f"Prevents unauthorized high-value {action_word}s above business threshold ({sym}{int(limit):,}).",
        )

    # 4. PII / Secret Redaction
    elif any(k in lower for k in ("expose", "leak", "redact", "hide", "never return", "password_hash", "ssn", "api_key", "pii", "sensitive field")):
        fields = _extract_fields(lower, KNOWN_SENSITIVE_FIELDS)
        # Also pull backticked or snake_case tokens if user specified custom field names
        if not fields:
            fields = ["password_hash", "ssn", "api_key"]
            notes.append("No explicit field names matched; defaulted to standard secret/PII set.")
        else:
            notes.append(f"Extracted sensitive response fields: {fields}")
        exempt = ["admin"] if "non-admin" in lower else []
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.PII_REDACTION, sentence),
            title=f"Redact sensitive fields ({', '.join(fields[:4])})",
            intent_text=sentence,
            category=PolicyCategory.PII_REDACTION,
            effect=Effect.REDACT,
            severity=Severity.CRITICAL,
            subjects=["non-admin"] if "non-admin" in lower else ["user", "support", "viewer", "anonymous"],
            actions=["GET", "POST", "PATCH", "PUT"],
            resource_pattern=paths[0] if paths else "/*",
            conditions=PolicyConditions(forbidden_fields=fields, roles_exempt=exempt),
            owasp_ref=OWASP_MAP[PolicyCategory.PII_REDACTION],
            confidence=0.96,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Guarantees sensitive PII and credential hashes never leave the API boundary to unauthorized roles.",
        )

    # 5. Export / Bulk record cap
    elif "export" in lower or any(k in lower for k in ("records per request", "rows per request", "bulk")):
        cap = int(
            _extract_number(
                r"(?:more than|over|exceed(?:ing)?|cap(?:\s+\w+){0,2}\s+at|limit(?:\s+\w+){0,2}\s+(?:to|at)|max(?:imum)?(?:\s+of)?|\bat\b|\bto\b)\s*([\d,]+)\s*(?:records|rows|items)?",
                sentence,
            )
            or 50
        )
        notes.append(f"Extracted export ceiling of {cap} records per request")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.EXPORT_LIMIT, sentence),
            title=f"Limit bulk exports to {cap} records per request",
            intent_text=sentence,
            category=PolicyCategory.EXPORT_LIMIT,
            effect=Effect.LIMIT,
            severity=Severity.HIGH,
            subjects=["any"],
            actions=["GET", "POST"],
            resource_pattern=paths[0] if paths else "/exports/*",
            conditions=PolicyConditions(max_records=cap),
            owasp_ref=OWASP_MAP[PolicyCategory.EXPORT_LIMIT],
            confidence=0.94,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Mitigates automated bulk scraping and accidental mass data exfiltration.",
        )

    # 6. Rate Limiting
    elif any(
        k in lower
        for k in (
            "rate limit",
            "rate-limit",
            "throttle",
            "attempts per minute",
            "tries per minute",
            "requests per minute",
            "calls per minute",
            "tries/min",
            "attempts/min",
            "requests/min",
            "calls/min",
            "login tries",
            "login attempts",
            "req/min",
            "brute",
        )
    ) or re.search(r"\b\d+\s*(?:tries|try|attempts?|requests?|req|calls?)\s*(?:/|\bper\b)\s*(?:min|minute|sec|second|hr|hour)\b", lower):
        max_req = int(_extract_number(r"(\d+)\s*(?:login\s+)?(?:requests?|attempts?|tries|try|req|calls?)", sentence) or 5)
        window = 60
        if "hour" in lower:
            window = 3600
        elif "second" in lower:
            window = 1
        target_path = paths[0] if paths else "/auth/login"
        notes.append(f"Extracted throttle threshold: {max_req} req / {window}s on {target_path}")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.RATE_LIMIT, sentence),
            title=f"Limit {target_path} to {max_req} tries per {window}s",
            intent_text=sentence,
            category=PolicyCategory.RATE_LIMIT,
            effect=Effect.LIMIT,
            severity=Severity.HIGH,
            subjects=["any"],
            actions=["POST", "GET"],
            resource_pattern=target_path,
            conditions=PolicyConditions(max_requests=max_req, window_seconds=window),
            owasp_ref=OWASP_MAP[PolicyCategory.RATE_LIMIT],
            confidence=0.95,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Blocks credential stuffing, OTP enumeration, and request floods.",
        )

    # 7. Outbound Webhook Allowlist / SSRF
    elif any(k in lower for k in ("webhook", "outbound", "ssrf", "localhost", "private ip", "metadata", "approved domain", "allowed domain")):
        domains = re.findall(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", lower)
        domains = [d for d in dict.fromkeys(domains) if not d.endswith((".py", ".json", ".yaml"))]
        if not domains:
            domains = ["hooks.novapay.io", "api.stripe.com"]
        blocked_cidrs = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
        notes.append(f"Extracted outbound domain allowlist={domains} and blocked private/metadata CIDRs")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.OUTBOUND_ALLOWLIST, sentence),
            title="Restrict outbound webhooks to approved domains (SSRF guard)",
            intent_text=sentence,
            category=PolicyCategory.OUTBOUND_ALLOWLIST,
            effect=Effect.DENY,
            severity=Severity.CRITICAL,
            subjects=["any"],
            actions=["POST"],
            resource_pattern=paths[0] if paths else "/webhooks/*",
            conditions=PolicyConditions(allowed_domains=domains, blocked_cidrs=blocked_cidrs),
            owasp_ref=OWASP_MAP[PolicyCategory.OUTBOUND_ALLOWLIST],
            confidence=0.94,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Blocks SSRF attacks reaching localhost services or cloud metadata credentials.",
        )

    # 8. Mass Assignment / Immutable Fields
    elif any(
        k in lower
        for k in (
            "modify their own",
            "change their own",
            "changing their",
            "updating their",
            "edit their own",
            "setting their",
            "promote themselves",
            "mass assignment",
            "mass-assignment",
            "is_admin",
            "cannot change role",
            "immutable",
        )
    ):
        fields = _extract_fields(lower, KNOWN_IMMUTABLE_FIELDS)
        if not fields:
            fields = ["role", "is_admin", "tenant_id"]
        notes.append(f"Protected immutable identity fields: {fields}")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.MASS_ASSIGNMENT, sentence),
            title=f"Block users from changing {', '.join(fields)}",
            intent_text=sentence,
            category=PolicyCategory.MASS_ASSIGNMENT,
            effect=Effect.DENY,
            severity=Severity.CRITICAL,
            subjects=["non-admin"],
            actions=["PATCH", "PUT", "POST"],
            resource_pattern=paths[0] if paths else "/users/*",
            conditions=PolicyConditions(immutable_fields=fields, roles_exempt=["admin"]),
            owasp_ref=OWASP_MAP[PolicyCategory.MASS_ASSIGNMENT],
            confidence=0.95,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Stops privilege escalation via unexpected JSON properties in profile update requests.",
        )

    # 9. MFA / Required Header Guard
    elif any(k in lower for k in ("mfa", "header", "x-mfa", "step-up", "two-factor", "2fa")) or bool(
        re.search(r"\bX-[A-Za-z0-9-]{2,}\b", sentence)
    ):
        hdr_match = re.search(r"\b(X-[A-Za-z0-9-]+)\b", sentence, re.IGNORECASE)
        hdr = hdr_match.group(1) if hdr_match else "X-MFA-Verified"
        val_match = re.search(r"(?:set to|equals?|value)\s+['\"]?([A-Za-z0-9_-]+)['\"]?", sentence, re.IGNORECASE)
        val = val_match.group(1) if val_match else "true"
        notes.append(f"Required step-up header detected: {hdr}={val}")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.HEADER_REQUIREMENT, sentence),
            title=f"Require {hdr}: {val} on sensitive approvals",
            intent_text=sentence,
            category=PolicyCategory.HEADER_REQUIREMENT,
            effect=Effect.REQUIRE,
            severity=Severity.HIGH,
            subjects=["any"],
            actions=["POST", "PUT", "DELETE"],
            resource_pattern=paths[0] if paths else "/payouts/*",
            conditions=PolicyConditions(required_header=hdr, required_header_value=val),
            owasp_ref=OWASP_MAP[PolicyCategory.HEADER_REQUIREMENT],
            confidence=0.93,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Enforces step-up verification before high-impact financial or administrative mutations.",
        )

    # 10. CORS Policy
    elif "cors" in lower:
        origins = re.findall(r"https?://[^\s,;'\"]+", sentence)
        notes.append("Detected CORS restriction disallowing wildcard '*' origin.")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.CORS_POLICY, sentence),
            title="Disallow wildcard CORS origins",
            intent_text=sentence,
            category=PolicyCategory.CORS_POLICY,
            effect=Effect.DENY,
            severity=Severity.MEDIUM,
            subjects=["any"],
            actions=["GET", "POST", "OPTIONS"],
            resource_pattern="/*",
            conditions=PolicyConditions(allowed_origins=origins or ["https://app.novapay.io"]),
            owasp_ref=OWASP_MAP[PolicyCategory.CORS_POLICY],
            confidence=0.92,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Prevents arbitrary third-party websites from making credentialed cross-origin API reads.",
        )

    # 11. HTTP Method Restriction (Read-only / GET-only)
    elif any(k in lower for k in ("only use get", "only allow get", "get only", "read-only", "readonly", "only read")):
        subjects = [r for r in roles if r not in ("anonymous",)] or ["viewer"]
        # Prevent "read-only users" from mistakenly restricting regular "user" accounts
        if "viewer" in subjects and "user" in subjects and re.search(r"\b(?:read-?only)\s+users?\b", lower):
            subjects = [r for r in subjects if r != "user"]
        target = paths[0] if paths else "/invoices/*"
        notes.append(f"Detected read-only HTTP method restriction for {subjects}")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.METHOD_RESTRICTION, sentence),
            title=f"Restrict {', '.join(subjects)} to GET requests on {target}",
            intent_text=sentence,
            category=PolicyCategory.METHOD_RESTRICTION,
            effect=Effect.DENY,
            severity=Severity.HIGH,
            subjects=subjects,
            actions=["POST", "PUT", "PATCH", "DELETE"],
            resource_pattern=target,
            conditions=PolicyConditions(allowed_methods=["GET", "HEAD", "OPTIONS"], denied_methods=["POST", "PUT", "PATCH", "DELETE"]),
            owasp_ref=OWASP_MAP[PolicyCategory.METHOD_RESTRICTION],
            confidence=0.93,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Prevents read-only personas from modifying or deleting business records.",
        )

    # 12. Role-Based Access Control (Only admins...)
    elif any(k in lower for k in ("only admin", "admins can", "admin only", "except admin", "delete users", "/admin")):
        target = paths[0] if paths else "/admin/*"
        title = (
            "Only admins can delete users"
            if ("delete user" in lower and not paths)
            else f"Only admins can access {target}"
        )
        notes.append("Detected RBAC privilege restriction limiting access to admin role.")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.ROLE_ACCESS, sentence),
            title=title,
            intent_text=sentence,
            category=PolicyCategory.ROLE_ACCESS,
            effect=Effect.DENY,
            severity=Severity.CRITICAL,
            subjects=["non-admin"],
            actions=["GET", "POST", "PUT", "PATCH", "DELETE"],
            resource_pattern=target,
            conditions=PolicyConditions(roles_exempt=["admin"]),
            owasp_ref=OWASP_MAP[PolicyCategory.ROLE_ACCESS],
            confidence=0.94,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Enforces least privilege on administrative routes and destructive operations.",
        )

    # 13. Fallback Custom Intent (always compiles cleanly into editable IR)
    else:
        subjects = roles or ["any"]
        target = paths[0] if paths else "/*"
        effect = Effect.DENY if any(w in lower for w in ("never", "cannot", "must not", "forbid", "deny", "block")) else Effect.REQUIRE
        notes.append("Mapped via general intent fallback — refine conditions in Policy Studio if needed.")
        rule = PolicyRule(
            id=_rule_id(index, PolicyCategory.CUSTOM, sentence),
            title=sentence[:64].rstrip(".") + ("..." if len(sentence) > 64 else ""),
            intent_text=sentence,
            category=PolicyCategory.CUSTOM,
            effect=effect,
            severity=Severity.MEDIUM,
            subjects=subjects,
            actions=["GET", "POST", "PUT", "PATCH", "DELETE"],
            resource_pattern=target,
            conditions=PolicyConditions(note="Custom compiled rule — review resource pattern & conditions."),
            owasp_ref=OWASP_MAP[PolicyCategory.CUSTOM],
            confidence=0.68,
            compiler_source="deterministic",
            compilation_notes=notes,
            rationale="Custom developer requirement captured in Policy IR for manual tuning and audit tracking.",
        )

    rule.probes = _build_probes_for_rule(rule)
    return rule


def _try_llm_available() -> Optional[str]:
    if os.getenv("OPENROUTER_API_KEY"):
        return "openrouter"
    if os.getenv("OPENAI_API_KEY"):
        return "openai"
    if os.getenv("GEMINI_API_KEY"):
        return "gemini"
    return None


def policy_to_yaml(policy: PolicyDocument) -> str:
    payload = {
        "apiVersion": "intentlock.io/v1",
        "kind": "SecurityPolicy",
        "metadata": {
            "id": policy.id,
            "name": policy.name,
            "targetApp": policy.target_app,
            "version": policy.version,
        },
        "spec": {
            "rules": [
                {
                    "id": r.id,
                    "title": r.title,
                    "category": r.category.value,
                    "effect": r.effect.value,
                    "severity": r.severity.value,
                    "enabled": r.enabled,
                    "subjects": r.subjects,
                    "actions": r.actions,
                    "resource": r.resource_pattern,
                    "owasp": r.owasp_ref,
                    "conditions": r.conditions.model_dump(exclude_none=True, exclude_defaults=True),
                    "intent": r.intent_text,
                }
                for r in policy.rules
            ]
        },
    }
    return yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)


def compile_intent(
    intent_text: str,
    name: str = "Active Security Policy",
    description: str = "",
    target_app: str = "NovaPay Billing & Support API",
    use_llm_if_available: bool = False,
) -> tuple[PolicyDocument, str, str, dict[str, Any], list[str]]:
    """Compile plain-English security requirements into a typed, verifiable PolicyDocument."""
    statements = split_intent_statements(intent_text)
    warnings: list[str] = []
    llm_provider = _try_llm_available() if use_llm_if_available else None
    compiler_mode = "deterministic"

    if use_llm_if_available and not llm_provider:
        warnings.append("No LLM API key detected in environment; using offline Deterministic Intent Compiler (recommended for reliable demos).")

    if not statements:
        warnings.append("No intent statements detected. Add at least one natural-language security rule.")

    rules = [_compile_sentence_deterministic(stmt, idx + 1) for idx, stmt in enumerate(statements)]

    # Deduplicate exact duplicate categories with identical rule titles
    low_conf = [r.id for r in rules if r.confidence < 0.75]
    if low_conf:
        warnings.append(
            f"{len(low_conf)} rule(s) ({', '.join(low_conf)}) used best-effort parsing; you can tune them inline in the Policy IR inspector."
        )

    pol_hash = hashlib.sha1((name + "::" + intent_text).encode("utf-8")).hexdigest()[:8].upper()
    policy = PolicyDocument(
        id=f"POL-{pol_hash}",
        name=name.strip() or "Active Security Policy",
        description=description.strip() or f"Compiled from {len(rules)} natural-language security requirement(s).",
        version="1.0.0",
        target_app=target_app,
        intent_text=intent_text,
        rules=rules,
        created_at=utc_now_iso(),
        updated_at=utc_now_iso(),
    )

    total_probes = sum(len(r.probes) for r in rules)
    severity_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    category_counts: dict[str, int] = {}
    for r in rules:
        severity_counts[r.severity.value] = severity_counts.get(r.severity.value, 0) + 1
        category_counts[r.category.value] = category_counts.get(r.category.value, 0) + 1

    avg_conf = round(sum(r.confidence for r in rules) / len(rules), 2) if rules else 0.0
    summary = {
        "rule_count": len(rules),
        "probe_count": total_probes,
        "average_confidence": avg_conf,
        "severity_counts": severity_counts,
        "category_counts": category_counts,
        "compiler_mode": compiler_mode,
        "json_bytes": len(json.dumps(policy.model_dump())),
    }

    return policy, compiler_mode, policy_to_yaml(policy), summary, warnings
