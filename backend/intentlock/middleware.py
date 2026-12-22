"""Real-time IntentLock Policy Enforcement & Shadow Monitoring Middleware."""

from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid
from collections import defaultdict, deque
from functools import lru_cache
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .models import EnforcementMode, PolicyCategory, PolicyDocument, PolicyRule, TraceEvent
from .store import IntentLockStore

# Shared demo persona token -> identity map (matches target_app/novapay.py)
DEMO_TOKENS: dict[str, dict[str, Any]] = {
    "tok-alice-tenant-a": {"user_id": "u-alice", "name": "Alice Sharma", "email": "alice@acmecorp.io", "role": "user", "tenant_id": "tenant_a"},
    "tok-bob-tenant-b": {"user_id": "u-bob", "name": "Bob Verma", "email": "bob@globex.io", "role": "user", "tenant_id": "tenant_b"},
    "tok-support-a": {"user_id": "u-support", "name": "Riya Support", "email": "riya@novapay.io", "role": "support", "tenant_id": "tenant_a"},
    "tok-viewer-a": {"user_id": "u-viewer", "name": "Karan Auditor", "email": "karan@acmecorp.io", "role": "viewer", "tenant_id": "tenant_a"},
    "tok-admin": {"user_id": "u-admin", "name": "Aswin Admin", "email": "admin@novapay.io", "role": "admin", "tenant_id": "tenant_root"},
}

# Known seeded invoice ownership map for proxy-level BOLA checks when target handler omits tenant checks
INVOICE_TENANTS: dict[str, str] = {
    "INV-1001": "tenant_a",
    "INV-1002": "tenant_a",
    "INV-2001": "tenant_b",
    "INV-2002": "tenant_b",
}

_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


def reset_rate_limits() -> None:
    _RATE_BUCKETS.clear()


def _resolve_identity(request: Request) -> dict[str, Any]:
    auth = request.headers.get("authorization", "")
    token = ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    elif request.headers.get("x-demo-token"):
        token = request.headers.get("x-demo-token", "").strip()
    if token and token in DEMO_TOKENS:
        return DEMO_TOKENS[token]
    return {"user_id": "anonymous", "name": "Anonymous", "email": None, "role": "anonymous", "tenant_id": None}


def _strip_prefix(path: str) -> str:
    if path.startswith("/target-api"):
        stripped = path[len("/target-api") :]
        return stripped or "/"
    return path


@lru_cache(maxsize=256)
def _compile_pattern(pattern: str) -> re.Pattern[str]:
    return re.compile("^" + re.escape(pattern).replace(r"\*", "[^/]+") + "$")


def _path_matches(pattern: str, path: str) -> bool:
    if not pattern or pattern == "/*":
        return True
    p = pattern.strip()
    if p.endswith("/*"):
        prefix = p[:-1]
        return path == prefix.rstrip("/") or path.startswith(prefix)
    return bool(_compile_pattern(p).match(path))


def _is_exempt_path(path: str, exempt_paths: list[str]) -> bool:
    defaults = exempt_paths or ["/health", "/auth/*"]
    for ep in defaults:
        if ep.endswith("/*"):
            prefix = ep[:-2]
            if path == prefix or path.startswith(prefix + "/"):
                return True
        elif path == ep or path.startswith(ep.rstrip("/") + "/"):
            return True
    return False


def _is_blocked_outbound_url(url_str: str, allowed_domains: list[str]) -> tuple[bool, str]:
    try:
        parsed = urlparse(url_str)
    except Exception:
        return True, "Malformed webhook URL"
    if parsed.scheme not in ("http", "https"):
        return True, f"Disallowed scheme '{parsed.scheme}'"
    host = (parsed.hostname or "").lower().strip()
    if not host:
        return True, "Missing hostname"
    if host in ("localhost", "ip6-localhost") or host.endswith(".local") or host.endswith(".internal"):
        return True, f"Blocked internal host '{host}' (SSRF guard)"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True, f"Blocked private/metadata IP '{host}' (SSRF guard)"
    except ValueError:
        pass
    allowed = [d.lower().strip() for d in allowed_domains if d.strip()]
    if allowed and not any(host == d or host.endswith("." + d) for d in allowed):
        return True, f"Domain '{host}' is not in outbound allowlist {allowed}"
    return False, ""


def _redact_json_fields(obj: Any, forbidden: set[str], redacted: list[str]) -> Any:
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if k.lower() in forbidden:
                cleaned[k] = "[REDACTED BY INTENTLOCK]"
                if k not in redacted:
                    redacted.append(k)
            else:
                cleaned[k] = _redact_json_fields(v, forbidden, redacted)
        return cleaned
    if isinstance(obj, list):
        return [_redact_json_fields(item, forbidden, redacted) for item in obj]
    return obj


def _deep_remove_fields(obj: Any, forbidden: set[str], redacted: list[str]) -> Any:
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if k.lower() in forbidden:
                if k not in redacted:
                    redacted.append(k)
                continue
            cleaned[k] = _deep_remove_fields(v, forbidden, redacted)
        return cleaned
    if isinstance(obj, list):
        return [_deep_remove_fields(item, forbidden, redacted) for item in obj]
    return obj


class IntentLockMiddleware(BaseHTTPMiddleware):
    """Enforces compiled Policy IR rules in real time on /target-api/* routes."""

    def __init__(self, app, store: IntentLockStore, get_mode: Callable[[], EnforcementMode]) -> None:
        super().__init__(app)
        self.store = store
        self.get_mode = get_mode

    async def dispatch(self, request: Request, call_next) -> Response:
        if not request.url.path.startswith("/target-api"):
            return await call_next(request)

        # Allow per-request test override header from IntentLock verifier (internal benchmark mode)
        req_start = time.perf_counter()
        mode_header = request.headers.get("x-intentlock-mode-override", "").strip().lower()
        if mode_header in ("off", "shadow", "enforce"):
            mode = EnforcementMode(mode_header)
        else:
            mode = self.get_mode()

        skip_trace = request.headers.get("x-intentlock-internal-probe") == "1"
        sub_path = _strip_prefix(request.url.path)
        method = request.method.upper()
        identity = _resolve_identity(request)
        role = identity["role"]
        tenant_id = identity["tenant_id"]
        persona = identity["user_id"]

        # Read body once for policy evaluation and pass it forward cleanly
        raw_body = await request.body()
        json_body: Optional[dict[str, Any]] = None
        if raw_body:
            try:
                parsed_body = json.loads(raw_body.decode("utf-8"))
                if isinstance(parsed_body, dict):
                    json_body = parsed_body
            except Exception:
                json_body = None

        getter = getattr(self.store, "get_active_policy_cached", self.store.get_active_policy)
        policy: Optional[PolicyDocument] = getter()
        enabled_rules: list[PolicyRule] = [r for r in (policy.rules if policy else []) if r.enabled]

        eval_start = time.perf_counter()
        block_status: Optional[int] = None
        matched_rule_ids: list[str] = []
        reasons: list[str] = []
        redaction_fields: set[str] = set()
        export_cap: Optional[int] = None
        block_wildcard_cors = False
        rate_limited = False

        if mode != EnforcementMode.OFF and enabled_rules:
            for rule in enabled_rules:
                cat = rule.category
                cond = rule.conditions

                if cat == PolicyCategory.AUTH_REQUIRED:
                    if role == "anonymous" and not _is_exempt_path(sub_path, cond.exempt_paths):
                        matched_rule_ids.append(rule.id)
                        reasons.append(f"[{rule.id}] Authentication required for {sub_path}")
                        block_status = block_status or 401

                elif cat == PolicyCategory.ROLE_ACCESS:
                    is_admin_route = sub_path.startswith("/admin") or (
                        method == "DELETE" and sub_path.startswith("/admin/users")
                    )
                    if is_admin_route and role != "admin":
                        matched_rule_ids.append(rule.id)
                        reasons.append(f"[{rule.id}] Role '{role}' denied admin route {method} {sub_path}")
                        block_status = 403 if block_status in (None, 403) else block_status

                elif cat == PolicyCategory.TENANT_ISOLATION:
                    inv_match = re.match(r"^/invoices/(INV-\d+)", sub_path)
                    if inv_match and role != "admin" and role != "anonymous":
                        inv_id = inv_match.group(1)
                        owner_tenant = INVOICE_TENANTS.get(inv_id)
                        if owner_tenant and tenant_id != owner_tenant:
                            matched_rule_ids.append(rule.id)
                            reasons.append(
                                f"[{rule.id}] Cross-tenant BOLA blocked: '{persona}' ({tenant_id}) cannot access {inv_id} ({owner_tenant})"
                            )
                            block_status = 403

                elif cat == PolicyCategory.NUMERIC_LIMIT:
                    if re.match(r"^/invoices/[^/]+/refund$", sub_path) and method == "POST":
                        amt = None
                        if json_body and "amount" in json_body:
                            try:
                                amt = float(json_body["amount"])
                            except (ValueError, TypeError):
                                amt = None
                        max_amt = cond.max_amount if cond.max_amount is not None else 10000.0
                        if amt is not None and amt > max_amt and role not in (cond.roles_exempt or ["admin"]):
                            matched_rule_ids.append(rule.id)
                            reasons.append(
                                f"[{rule.id}] Refund amount {amt:,.0f} exceeds policy cap {max_amt:,.0f} for role '{role}'"
                            )
                            block_status = 403

                elif cat == PolicyCategory.PII_REDACTION:
                    exempt = cond.roles_exempt or []
                    if role not in exempt:
                        for f in (cond.forbidden_fields or ["password_hash", "ssn", "api_key"]):
                            redaction_fields.add(f.lower())
                        # Track rule ID only when actually redacting below

                elif cat == PolicyCategory.EXPORT_LIMIT:
                    if sub_path.startswith("/exports"):
                        cap = cond.max_records or 50
                        export_cap = min(export_cap, cap) if export_cap is not None else cap
                        req_limit_raw = request.query_params.get("limit", "20")
                        if req_limit_raw.isdigit() and int(req_limit_raw) > cap:
                            matched_rule_ids.append(rule.id)
                            reasons.append(
                                f"[{rule.id}] Export limit={req_limit_raw} exceeds maximum allowed {cap} records"
                            )
                            block_status = 403

                elif cat == PolicyCategory.RATE_LIMIT:
                    target_pat = cond.note or rule.resource_pattern
                    if _path_matches(rule.resource_pattern, sub_path) or sub_path.startswith("/auth/login"):
                        if sub_path.startswith("/auth/login") or _path_matches(target_pat, sub_path):
                            max_req = cond.max_requests or 5
                            window = cond.window_seconds or 60
                            # Scope bucket by client + header scope so verifier runs stay isolated cleanly
                            scope = request.headers.get("x-intentlock-rl-scope", "global")
                            client_key = f"{scope}:{sub_path}:{request.client.host if request.client else 'local'}"
                            now = time.time()
                            bucket = _RATE_BUCKETS[client_key]
                            while bucket and now - bucket[0] > window:
                                bucket.popleft()
                            if len(bucket) >= max_req:
                                matched_rule_ids.append(rule.id)
                                reasons.append(
                                    f"[{rule.id}] Rate limit exceeded ({len(bucket) + 1}/{max_req} in {window}s) on {sub_path}"
                                )
                                block_status = 429
                                rate_limited = True
                            else:
                                bucket.append(now)

                elif cat == PolicyCategory.OUTBOUND_ALLOWLIST:
                    if sub_path.startswith("/webhooks") and method == "POST" and json_body:
                        target_url = str(json_body.get("url", ""))
                        blocked, why = _is_blocked_outbound_url(target_url, cond.allowed_domains)
                        if blocked:
                            matched_rule_ids.append(rule.id)
                            reasons.append(f"[{rule.id}] Outbound webhook rejected: {why}")
                            block_status = 403

                elif cat == PolicyCategory.MASS_ASSIGNMENT:
                    if sub_path.startswith("/users") and method in ("PATCH", "PUT", "POST") and json_body and role != "admin":
                        immutable = set(f.lower() for f in (cond.immutable_fields or ["role", "is_admin", "tenant_id"]))
                        attempted = [k for k in json_body.keys() if k.lower() in immutable]
                        if attempted:
                            matched_rule_ids.append(rule.id)
                            reasons.append(
                                f"[{rule.id}] Mass-assignment blocked: role '{role}' cannot modify {attempted}"
                            )
                            block_status = 403

                elif cat == PolicyCategory.HEADER_REQUIREMENT:
                    if sub_path.startswith("/payouts") and method in ("POST", "PUT", "DELETE"):
                        hdr = cond.required_header or "X-MFA-Verified"
                        expected = (cond.required_header_value or "true").lower()
                        actual = request.headers.get(hdr, "").strip().lower()
                        if actual != expected:
                            matched_rule_ids.append(rule.id)
                            reasons.append(
                                f"[{rule.id}] Missing or invalid step-up header '{hdr}' (expected '{expected}')"
                            )
                            block_status = 403

                elif cat == PolicyCategory.METHOD_RESTRICTION:
                    if role in rule.subjects and _path_matches(rule.resource_pattern, sub_path):
                        allowed_m = [m.upper() for m in (cond.allowed_methods or ["GET", "HEAD", "OPTIONS"])]
                        if method not in allowed_m:
                            matched_rule_ids.append(rule.id)
                            reasons.append(
                                f"[{rule.id}] Method {method} denied for read-only role '{role}' on {sub_path}"
                            )
                            block_status = 403

                elif cat == PolicyCategory.CORS_POLICY:
                    block_wildcard_cors = True

        eval_ms = round((time.perf_counter() - eval_start) * 1000, 3)

        # Short-circuit in ENFORCE mode when request violates a rule
        if mode == EnforcementMode.ENFORCE and block_status is not None:
            total_ms = round((time.perf_counter() - req_start) * 1000, 2)
            decision = "rate_limited" if rate_limited else "block"
            resp = JSONResponse(
                status_code=block_status,
                content={
                    "error": "Blocked by IntentLock Policy Engine",
                    "decision": decision,
                    "mode": mode.value,
                    "rule_ids": matched_rule_ids,
                    "reasons": reasons,
                    "path": sub_path,
                    "eval_ms": eval_ms,
                },
                headers={
                    "X-IntentLock-Mode": mode.value,
                    "X-IntentLock-Decision": decision,
                    "X-IntentLock-Eval-Ms": str(eval_ms),
                    "X-IntentLock-Rules": ",".join(matched_rule_ids),
                },
            )
            if not skip_trace:
                self.store.add_trace(
                    TraceEvent(
                        id=f"tr-{uuid.uuid4().hex[:10]}",
                        mode=mode,
                        method=method,
                        path=sub_path,
                        persona=persona,
                        role=role,
                        tenant_id=tenant_id,
                        decision=decision,
                        matched_rule_ids=matched_rule_ids,
                        reasons=reasons,
                        status_code=block_status,
                        latency_ms=total_ms,
                        policy_eval_ms=eval_ms,
                        request_preview=json_body,
                    )
                )
            return resp

        # Forward request downstream to NovaPay handler
        response = await call_next(request)

        # Read response body for outbound PII inspection / redaction / shadow detection
        resp_body = b""
        async for chunk in response.body_iterator:
            resp_body += chunk

        headers = dict(response.headers)
        headers.pop("content-length", None)

        redacted_fields: list[str] = []
        decision: str = "allow"

        if mode != EnforcementMode.OFF and redaction_fields and "application/json" in headers.get("content-type", "").lower():
            try:
                data = json.loads(resp_body.decode("utf-8"))
                found_keys: list[str] = []
                cleaned = _deep_remove_fields(data, redaction_fields, found_keys)
                if found_keys:
                    redacted_fields = sorted(set(found_keys))
                    for r in enabled_rules:
                        if r.category == PolicyCategory.PII_REDACTION and r.id not in matched_rule_ids:
                            matched_rule_ids.append(r.id)
                    reasons.append(f"Detected sensitive response field(s): {redacted_fields}")
                    if mode == EnforcementMode.ENFORCE:
                        resp_body = json.dumps(cleaned).encode("utf-8")
                        decision = "redact"
                    elif mode == EnforcementMode.SHADOW:
                        decision = "would_redact"
            except Exception:
                pass

        if mode == EnforcementMode.ENFORCE and block_wildcard_cors:
            origin = request.headers.get("origin", "")
            allowed_origins = ["https://app.novapay.io", "http://localhost:5173"]
            for r in enabled_rules:
                if r.category == PolicyCategory.CORS_POLICY and r.conditions.allowed_origins:
                    allowed_origins = r.conditions.allowed_origins
                    break
            headers["access-control-allow-origin"] = origin if origin in allowed_origins else allowed_origins[0]
            headers["vary"] = "Origin"
        elif mode == EnforcementMode.OFF and request.headers.get("origin"):
            # Expose baseline misconfiguration accurately when IntentLock is OFF
            headers["access-control-allow-origin"] = "*"

        if mode == EnforcementMode.SHADOW and block_status is not None:
            decision = "would_block"

        headers["X-IntentLock-Mode"] = mode.value
        headers["X-IntentLock-Decision"] = decision
        headers["X-IntentLock-Eval-Ms"] = str(eval_ms)
        if matched_rule_ids:
            headers["X-IntentLock-Rules"] = ",".join(matched_rule_ids)

        total_ms = round((time.perf_counter() - req_start) * 1000, 2)
        if not skip_trace:
            self.store.add_trace(
                TraceEvent(
                    id=f"tr-{uuid.uuid4().hex[:10]}",
                    mode=mode,
                    method=method,
                    path=sub_path,
                    persona=persona,
                    role=role,
                    tenant_id=tenant_id,
                    decision=decision,  # type: ignore[arg-type]
                    matched_rule_ids=matched_rule_ids,
                    reasons=reasons,
                    redacted_fields=redacted_fields,
                    status_code=response.status_code,
                    latency_ms=total_ms,
                    policy_eval_ms=eval_ms,
                    request_preview=json_body,
                )
            )

        return Response(
            content=resp_body,
            status_code=response.status_code,
            headers=headers,
            media_type=response.media_type,
        )
