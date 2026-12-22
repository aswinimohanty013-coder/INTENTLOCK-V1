from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class PolicyCategory(str, Enum):
    AUTH_REQUIRED = "auth_required"
    ROLE_ACCESS = "role_access"
    TENANT_ISOLATION = "tenant_isolation"
    NUMERIC_LIMIT = "numeric_limit"
    EXPORT_LIMIT = "export_limit"
    PII_REDACTION = "pii_redaction"
    RATE_LIMIT = "rate_limit"
    OUTBOUND_ALLOWLIST = "outbound_allowlist"
    METHOD_RESTRICTION = "method_restriction"
    MASS_ASSIGNMENT = "mass_assignment"
    HEADER_REQUIREMENT = "header_requirement"
    CORS_POLICY = "cors_policy"
    CUSTOM = "custom"


class Effect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE = "require"
    REDACT = "redact"
    LIMIT = "limit"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class EnforcementMode(str, Enum):
    OFF = "off"
    SHADOW = "shadow"
    ENFORCE = "enforce"


class PolicyConditions(BaseModel):
    max_amount: Optional[float] = None
    currency: Optional[str] = None
    max_records: Optional[int] = None
    max_requests: Optional[int] = None
    window_seconds: Optional[int] = None
    forbidden_fields: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    blocked_cidrs: list[str] = Field(default_factory=list)
    allowed_methods: list[str] = Field(default_factory=list)
    denied_methods: list[str] = Field(default_factory=list)
    immutable_fields: list[str] = Field(default_factory=list)
    required_header: Optional[str] = None
    required_header_value: Optional[str] = None
    allowed_origins: list[str] = Field(default_factory=list)
    exempt_paths: list[str] = Field(default_factory=list)
    same_tenant: bool = False
    same_owner: bool = False
    amount_field: Optional[str] = None
    target_field: Optional[str] = None
    roles_exempt: list[str] = Field(default_factory=list)
    note: Optional[str] = None


class TestProbeSpec(BaseModel):
    id: str
    title: str
    method: str
    path: str
    persona: str
    description: str
    expected_outcome: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: Optional[dict[str, Any]] = None
    repeat: int = 1
    check_type: str = "http_status"


class PolicyRule(BaseModel):
    id: str
    title: str
    intent_text: str
    category: PolicyCategory
    effect: Effect
    severity: Severity = Severity.HIGH
    subjects: list[str] = Field(default_factory=lambda: ["any"])
    actions: list[str] = Field(default_factory=lambda: ["*"])
    resource_pattern: str = "/*"
    conditions: PolicyConditions = Field(default_factory=PolicyConditions)
    owasp_ref: str = "API1:2023"
    enabled: bool = True
    confidence: float = Field(default=0.95, ge=0.0, le=1.0)
    compiler_source: Literal["deterministic", "llm_hybrid", "manual"] = "deterministic"
    compilation_notes: list[str] = Field(default_factory=list)
    rationale: str = ""
    probes: list[TestProbeSpec] = Field(default_factory=list)


class PolicyDocument(BaseModel):
    id: str
    name: str
    description: str = ""
    version: str = "1.0.0"
    target_app: str = "NovaPay Billing & Support API"
    intent_text: str
    rules: list[PolicyRule] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class CompileRequest(BaseModel):
    name: str = "Active Security Policy"
    description: str = ""
    intent_text: str
    target_app: str = "NovaPay Billing & Support API"
    use_llm_if_available: bool = False


class CompileResponse(BaseModel):
    policy: PolicyDocument
    compiler_mode: str
    yaml_dsl: str
    summary: dict[str, Any]
    warnings: list[str] = Field(default_factory=list)


class EvidenceSnapshot(BaseModel):
    method: str
    url: str
    persona: str
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body: Optional[dict[str, Any]] = None
    status_code: int
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body_preview: Any = None
    latency_ms: float = 0.0
    extra: dict[str, Any] = Field(default_factory=dict)


class ProbeResult(BaseModel):
    probe_id: str
    rule_id: str
    rule_title: str
    category: PolicyCategory
    severity: Severity
    owasp_ref: str
    status: Literal["pass", "fail", "warning", "error"]
    title: str
    persona: str
    expected: str
    actual: str
    explanation: str
    remediation: str
    source_location: Optional[str] = None
    evidence: Optional[EvidenceSnapshot] = None
    duration_ms: float = 0.0


class VerificationRun(BaseModel):
    run_id: str
    policy_id: str
    policy_name: str
    enforcement_mode: EnforcementMode
    target_label: str
    target_url: Optional[str] = None
    started_at: str = Field(default_factory=utc_now_iso)
    finished_at: str = Field(default_factory=utc_now_iso)
    duration_ms: float = 0.0
    score: int = 0
    total_probes: int = 0
    passed: int = 0
    failed: int = 0
    warnings: int = 0
    results: list[ProbeResult] = Field(default_factory=list)
    by_category: dict[str, dict[str, int]] = Field(default_factory=dict)
    by_severity: dict[str, int] = Field(default_factory=dict)
    proof_hash: str = ""


class VerifyRequest(BaseModel):
    policy_id: Optional[str] = None
    rules: Optional[list[PolicyRule]] = None
    target_url: Optional[str] = None
    mode_override: Optional[EnforcementMode] = None


class RouteAuditItem(BaseModel):
    method: str
    path: str
    handler_name: str
    file_path: str
    line_number: int
    auth_guard_detected: bool
    role_guard_detected: bool
    tenant_guard_detected: bool
    rate_limit_detected: bool
    sensitive_fields_referenced: list[str] = Field(default_factory=list)
    outbound_call_detected: bool = False
    risk_level: Severity = Severity.LOW
    findings: list[str] = Field(default_factory=list)
    source_excerpt: str = ""


class StaticAuditRequest(BaseModel):
    code: Optional[str] = None
    openapi_spec: Optional[dict[str, Any]] = None
    filename: str = "uploaded_api.py"


class StaticAuditResponse(BaseModel):
    source_label: str
    routes: list[RouteAuditItem]
    summary: dict[str, Any]
    policy_coverage: list[dict[str, Any]] = Field(default_factory=list)


class TraceEvent(BaseModel):
    id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    mode: EnforcementMode
    method: str
    path: str
    persona: str
    role: str
    tenant_id: Optional[str] = None
    decision: Literal["allow", "block", "redact", "would_block", "would_redact", "rate_limited"]
    matched_rule_ids: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    redacted_fields: list[str] = Field(default_factory=list)
    status_code: int = 200
    latency_ms: float = 0.0
    policy_eval_ms: float = 0.0
    request_preview: Optional[dict[str, Any]] = None


class PlaygroundRequest(BaseModel):
    persona: str = "alice"
    method: str = "GET"
    path: str = "/target-api/invoices"
    body: Optional[dict[str, Any]] = None
    headers: dict[str, str] = Field(default_factory=dict)


class PlaygroundBurstRequest(BaseModel):
    persona: str = "anonymous"
    method: str = "POST"
    path: str = "/target-api/auth/login"
    body: Optional[dict[str, Any]] = None
    count: int = Field(default=7, ge=2, le=15)


class ModeUpdateRequest(BaseModel):
    mode: EnforcementMode


class RuleToggleRequest(BaseModel):
    enabled: bool


class RulePatchRequest(BaseModel):
    title: Optional[str] = None
    severity: Optional[Severity] = None
    enabled: Optional[bool] = None
    resource_pattern: Optional[str] = None
    subjects: Optional[list[str]] = None
    conditions: Optional[PolicyConditions] = None
