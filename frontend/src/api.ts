import type {
  BootstrapResponse,
  EnforcementMode,
  ExportArtifact,
  PolicyConditions,
  PolicyDocument,
  Severity,
  StaticAuditResponse,
  TraceEvent,
  VerificationRun,
  WorkspaceAiStatus,
  WorkspaceEngineMode,
  WorkspaceFileInput,
  WorkspaceHistoryItem,
  WorkspaceLiveProbeResult,
  WorkspaceLiveTestResult,
  WorkspaceResult,
} from "./types";

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options?.headers ?? {}) },
    ...options,
  });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      detail = err?.detail || err?.error || detail;
    } catch {
      // ignore json parse error
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  bootstrap: () => request<BootstrapResponse>("/api/v1/bootstrap"),

  compilePolicy: (payload: {
    name: string;
    description?: string;
    intent_text: string;
    target_app?: string;
    use_llm_if_available?: boolean;
  }) =>
    request<{
      policy: PolicyDocument;
      compiler_mode: string;
      yaml_dsl: string;
      summary: {
        rule_count: number;
        probe_count: number;
        average_confidence: number;
        severity_counts: Record<string, number>;
        category_counts: Record<string, number>;
        compiler_mode: string;
        json_bytes: number;
      };
      warnings: string[];
    }>("/api/v1/policies/compile", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  toggleRule: (ruleId: string, enabled: boolean) =>
    request<{ policy: PolicyDocument; yaml_dsl: string }>(`/api/v1/policies/active/rules/${ruleId}/toggle`, {
      method: "POST",
      body: JSON.stringify({ enabled }),
    }),

  updateRule: (
    ruleId: string,
    patch: {
      title?: string;
      severity?: Severity;
      enabled?: boolean;
      resource_pattern?: string;
      subjects?: string[];
      conditions?: PolicyConditions;
    }
  ) =>
    request<{ policy: PolicyDocument; yaml_dsl: string }>(`/api/v1/policies/active/rules/${ruleId}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),

  setMode: (mode: EnforcementMode) =>
    request<{ mode: EnforcementMode }>("/api/v1/mode", {
      method: "POST",
      body: JSON.stringify({ mode }),
    }),

  verify: (payload?: { target_url?: string; mode_override?: EnforcementMode }) =>
    request<{ run: VerificationRun }>("/api/v1/verify", {
      method: "POST",
      body: JSON.stringify(payload ?? {}),
    }),

  enforceAndVerify: () =>
    request<{
      mode: EnforcementMode;
      baseline_run: VerificationRun;
      enforced_run: VerificationRun;
    }>("/api/v1/enforce-and-verify", { method: "POST" }),

  auditTarget: () => request<StaticAuditResponse>("/api/v1/audit/target"),

  auditCustom: (payload: { code?: string; openapi_spec?: Record<string, unknown>; filename?: string }) =>
    request<StaticAuditResponse>("/api/v1/audit/custom", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  playgroundSend: (payload: {
    persona: string;
    method: string;
    path: string;
    body?: Record<string, unknown> | null;
    headers?: Record<string, string>;
  }) =>
    request<{
      status_code: number;
      headers: Record<string, string>;
      body: unknown;
      latest_trace: TraceEvent | null;
      traces: TraceEvent[];
    }>("/api/v1/playground/send", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  playgroundBurst: (payload: {
    persona?: string;
    method?: string;
    path?: string;
    body?: Record<string, unknown> | null;
    count?: number;
  }) =>
    request<{
      count: number;
      blocked_count: number;
      would_block_count: number;
      statuses: number[];
      attempts: Array<{ attempt: number; status_code: number; decision: string; eval_ms: string }>;
      mode: EnforcementMode;
      traces: TraceEvent[];
    }>("/api/v1/playground/burst", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  clearTraces: () => request<{ status: string }>("/api/v1/traces", { method: "DELETE" }),

  resetDemo: () =>
    request<{ status: string; mode: EnforcementMode; policy: PolicyDocument }>("/api/v1/demo/reset", {
      method: "POST",
    }),

  getExports: () => request<{ exports: Record<string, ExportArtifact> }>("/api/v1/exports"),

  aiStatus: () => request<WorkspaceAiStatus>("/api/v1/workspace/ai-status"),

  processWorkspace: (payload: {
    project_name: string;
    goal: string;
    mode?: WorkspaceEngineMode;
    ai_consent?: boolean;
    files: WorkspaceFileInput[];
  }) =>
    request<WorkspaceResult>("/api/v1/workspace/process", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  processLocalFolder: (payload: {
    folder_path: string;
    goal: string;
    mode?: WorkspaceEngineMode;
    ai_consent?: boolean;
  }) =>
    request<WorkspaceResult>("/api/v1/workspace/process-local", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  applyLocalFolder: (runId: string) =>
    request<{
      folder_path: string;
      backup_dir: string | null;
      written_files: string[];
      backed_up_files: string[];
    }>("/api/v1/workspace/apply-local", {
      method: "POST",
      body: JSON.stringify({ run_id: runId }),
    }),

  workspaceLiveTest: (payload: { run_id: string; mode: EnforcementMode }) =>
    request<WorkspaceLiveTestResult>("/api/v1/workspace/live-test", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  workspaceLiveProbe: (payload: { run_id: string; mode: EnforcementMode; scenario_id: string }) =>
    request<WorkspaceLiveProbeResult>("/api/v1/workspace/live-probe", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  downloadWorkspaceZip: async (result: WorkspaceResult): Promise<Blob> => {
    const res = await fetch("/api/v1/workspace/zip", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(result),
    });
    if (!res.ok) throw new Error(`ZIP download failed (${res.status})`);
    return res.blob();
  },

  workspaceHistory: () => request<{ history: WorkspaceHistoryItem[] }>("/api/v1/workspace/history"),

  workspaceRun: (runId: string) => request<WorkspaceResult>(`/api/v1/workspace/history/${runId}`),

  deleteWorkspaceRun: (runId: string) =>
    request<{ status: string }>(`/api/v1/workspace/history/${runId}`, { method: "DELETE" }),
};
