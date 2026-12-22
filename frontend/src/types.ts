export type EnforcementMode = "off" | "shadow" | "enforce";
export type Severity = "critical" | "high" | "medium" | "low";

export type PolicyCategory =
  | "auth_required"
  | "role_access"
  | "tenant_isolation"
  | "numeric_limit"
  | "export_limit"
  | "pii_redaction"
  | "rate_limit"
  | "outbound_allowlist"
  | "method_restriction"
  | "mass_assignment"
  | "header_requirement"
  | "cors_policy"
  | "custom";

export interface PolicyConditions {
  max_amount?: number | null;
  currency?: string | null;
  max_records?: number | null;
  max_requests?: number | null;
  window_seconds?: number | null;
  forbidden_fields?: string[];
  allowed_domains?: string[];
  blocked_cidrs?: string[];
  allowed_methods?: string[];
  denied_methods?: string[];
  immutable_fields?: string[];
  required_header?: string | null;
  required_header_value?: string | null;
  allowed_origins?: string[];
  exempt_paths?: string[];
  same_tenant?: boolean;
  same_owner?: boolean;
  amount_field?: string | null;
  target_field?: string | null;
  roles_exempt?: string[];
  note?: string | null;
}

export interface TestProbeSpec {
  id: string;
  title: string;
  method: string;
  path: string;
  persona: string;
  description: string;
  expected_outcome: string;
  headers: Record<string, string>;
  body?: Record<string, unknown> | null;
  repeat: number;
  check_type: string;
}

export interface PolicyRule {
  id: string;
  title: string;
  intent_text: string;
  category: PolicyCategory;
  effect: "allow" | "deny" | "require" | "redact" | "limit";
  severity: Severity;
  subjects: string[];
  actions: string[];
  resource_pattern: string;
  conditions: PolicyConditions;
  owasp_ref: string;
  enabled: boolean;
  confidence: number;
  compiler_source: "deterministic" | "llm_hybrid" | "manual";
  compilation_notes: string[];
  rationale: string;
  probes: TestProbeSpec[];
}

export interface PolicyDocument {
  id: string;
  name: string;
  description: string;
  version: string;
  target_app: string;
  intent_text: string;
  rules: PolicyRule[];
  created_at: string;
  updated_at: string;
}

export interface IntentPreset {
  id: string;
  name: string;
  badge: string;
  description: string;
  target_app: string;
  intent_text: string;
}

export interface EvidenceSnapshot {
  method: string;
  url: string;
  persona: string;
  request_headers: Record<string, string>;
  request_body?: Record<string, unknown> | null;
  status_code: number;
  response_headers: Record<string, string>;
  response_body_preview: unknown;
  latency_ms: number;
  extra: Record<string, unknown>;
}

export interface ProbeResult {
  probe_id: string;
  rule_id: string;
  rule_title: string;
  category: PolicyCategory;
  severity: Severity;
  owasp_ref: string;
  status: "pass" | "fail" | "warning" | "error";
  title: string;
  persona: string;
  expected: string;
  actual: string;
  explanation: string;
  remediation: string;
  source_location?: string | null;
  evidence?: EvidenceSnapshot | null;
  duration_ms: number;
}

export interface VerificationRun {
  run_id: string;
  policy_id: string;
  policy_name: string;
  enforcement_mode: EnforcementMode;
  target_label: string;
  target_url?: string | null;
  started_at: string;
  finished_at: string;
  duration_ms: number;
  score: number;
  total_probes: number;
  passed: number;
  failed: number;
  warnings: number;
  results: ProbeResult[];
  by_category: Record<string, { pass: number; fail: number }>;
  by_severity: Record<string, number>;
  proof_hash: string;
}

export interface RouteAuditItem {
  method: string;
  path: string;
  handler_name: string;
  file_path: string;
  line_number: number;
  auth_guard_detected: boolean;
  role_guard_detected: boolean;
  tenant_guard_detected: boolean;
  rate_limit_detected: boolean;
  sensitive_fields_referenced: string[];
  outbound_call_detected: boolean;
  risk_level: Severity;
  findings: string[];
  source_excerpt: string;
}

export interface StaticAuditResponse {
  source_label: string;
  routes: RouteAuditItem[];
  summary: {
    total_routes: number;
    protected_routes: number;
    unprotected_routes: number;
    sensitive_routes: number;
    ssrf_sinks: number;
    severity_counts: Record<string, number>;
  };
  policy_coverage: Array<{
    rule_id: string;
    title: string;
    category: string;
    enabled: boolean;
    probe_count: number;
  }>;
}

export interface TraceEvent {
  id: string;
  timestamp: string;
  mode: EnforcementMode;
  method: string;
  path: string;
  persona: string;
  role: string;
  tenant_id?: string | null;
  decision: "allow" | "block" | "redact" | "would_block" | "would_redact" | "rate_limited";
  matched_rule_ids: string[];
  reasons: string[];
  redacted_fields: string[];
  status_code: number;
  latency_ms: number;
  policy_eval_ms: number;
  request_preview?: Record<string, unknown> | null;
}

export interface Persona {
  id: string;
  label: string;
  role: string;
  tenant: string;
  badge: string;
}

export interface PolicyListItem {
  id: string;
  name: string;
  is_active: boolean;
  updated_at: string;
  rule_count: number;
  enabled_count: number;
}

export interface ExportArtifact {
  filename: string;
  language: string;
  content: string;
}

export interface BootstrapResponse {
  mode: EnforcementMode;
  active_policy: PolicyDocument;
  policy_yaml: string;
  policies: PolicyListItem[];
  presets: IntentPreset[];
  runs: VerificationRun[];
  latest_run: VerificationRun | null;
  baseline_run: VerificationRun | null;
  enforced_run: VerificationRun | null;
  traces: TraceEvent[];
  workspace_history: WorkspaceHistoryItem[];
  ai_status: WorkspaceAiStatus;
  personas: Persona[];
}

export type ActiveTab = "overview" | "studio" | "verify" | "audit" | "playground" | "exports";

export interface WorkspaceFileInput {
  path: string;
  content: string;
}

export interface WorkspaceIssue {
  file_path: string;
  line: number;
  severity: Severity;
  title: string;
  fix: string;
}

export interface WorkspaceUpgradedFile {
  path: string;
  upgraded: string;
  changed: boolean;
  changes: string[];
  diff: string;
  language: string;
  syntax_status: string;
}

export interface WorkspaceHistoryItem {
  run_id: string;
  project_name: string;
  goal: string;
  files_scanned: number;
  issues_found: number;
  files_changed: number;
  before_score: number;
  after_score: number;
  created_at: string;
}

export type WorkspaceEngineMode = "offline" | "hybrid" | "ai";

export interface WorkspaceAiStatus {
  configured: boolean;
  provider: string | null;
  model: string | null;
  used?: boolean;
  fallback_reason?: string | null;
}

export interface WorkspaceRuleTrace {
  id: string;
  intent_text: string;
  category: string;
  title: string;
  owasp_ref: string;
  params: string[];
  probe_count: number;
}

export interface WorkspaceProof {
  sha256_proof: string;
  syntax_checked: number;
  syntax_passed: number;
  syntax_failed: number;
  issues_fixed: number;
  guard_attached: boolean;
  prompt_clauses: number;
  probes_generated: number;
  rules_trace: WorkspaceRuleTrace[];
}

export interface WorkspaceResult {
  run_id: string;
  created_at: string;
  project_name: string;
  goal: string;
  engine_mode?: WorkspaceEngineMode;
  ai_status?: WorkspaceAiStatus;
  ai_summary?: string;
  proof?: WorkspaceProof;
  local_folder_path?: string;
  untouched_count?: number;
  untouched_preview?: string[];
  files_scanned: number;
  rejected_files: Array<{ path: string; reason: string }>;
  routes_found: number;
  issues_found: number;
  remaining_issues: number;
  remaining_issues_list?: WorkspaceIssue[];
  before_score: number;
  after_score: number;
  before_weakness_pct?: number;
  after_weakness_pct?: number;
  score_delta?: number;
  severity_breakdown?: {
    before: Record<Severity, number>;
    after: Record<Severity, number>;
  };
  files_changed: number;
  rules_compiled: number;
  warnings: string[];
  issues: WorkspaceIssue[];
  files: WorkspaceUpgradedFile[];
  combined_diff: string;
  policy_yaml: string;
  pytest_suite: string;
  summary_md: string;
  policy: PolicyDocument;
}

export interface WorkspaceLiveScenario {
  id: string;
  title: string;
  kind: "attack" | "normal" | "burst";
  persona: string;
  method: string;
  path: string;
  body?: Record<string, unknown> | null;
  expect: string;
}

export interface WorkspaceLiveProbeItem {
  probe_id: string;
  title: string;
  status: "pass" | "fail";
  actual: string;
  eval_ms: string;
  method: string;
  path: string;
}

export interface WorkspaceLiveTestResult {
  run_id: string;
  project_name: string;
  mode: EnforcementMode;
  score: number;
  passed: number;
  failed: number;
  total_probes: number;
  scenarios: WorkspaceLiveScenario[];
  results: WorkspaceLiveProbeItem[];
}

export interface WorkspaceLiveProbeResult {
  scenario: WorkspaceLiveScenario;
  status_code: number;
  decision: string;
  eval_ms: string;
  attempts: Array<{ attempt: number; status_code: number; decision: string; eval_ms: string }> | null;
}
