import type {EnforcementMode, PolicyCategory, Severity} from '../types';

export const CATEGORY_LABELS: Record<PolicyCategory, string> = {
  auth_required: 'Auth Boundary',
  role_access: 'RBAC Access',
  tenant_isolation: 'Tenant Isolation',
  numeric_limit: 'Numeric Cap',
  export_limit: 'Export Limit',
  pii_redaction: 'PII Redaction',
  rate_limit: 'Rate Limit',
  outbound_allowlist: 'SSRF Guard',
  method_restriction: 'Method Guard',
  mass_assignment: 'Mass Assignment',
  header_requirement: 'Step-Up MFA',
  cors_policy: 'CORS Policy',
  custom: 'Custom Rule',
};

export function SeverityBadge({severity}: {severity: Severity}) {
  const cls =
    severity === 'critical'
      ? 'text-rose-300 ring-rose-300/35 bg-rose-300/10'
      : severity === 'high'
      ? 'text-sunlit ring-sunlit/35 bg-sunlit/10'
      : severity === 'medium'
      ? 'text-earth ring-earth/35 bg-earth/10'
      : 'text-regolith/70 ring-white/20 bg-white/5';
  return (
    <span className={`inline-flex items-center rounded-[3px] px-1.5 py-0.5 font-mono text-[0.625rem] tracking-[0.1em] uppercase ring-1 ${cls}`}>
      {severity}
    </span>
  );
}

export function EffectBadge({effect}: {effect: string}) {
  const cls =
    effect === 'deny'
      ? 'text-rose-300 ring-rose-300/30 bg-rose-300/10'
      : effect === 'redact'
      ? 'text-earth ring-earth/30 bg-earth/10'
      : effect === 'limit'
      ? 'text-sunlit ring-sunlit/30 bg-sunlit/10'
      : 'text-regolith/80 ring-white/20 bg-white/5';
  return (
    <span className={`inline-flex items-center rounded-[3px] px-1.5 py-0.5 font-mono text-[0.625rem] tracking-[0.1em] uppercase ring-1 ${cls}`}>
      {effect}
    </span>
  );
}

export function MethodBadge({method}: {method: string}) {
  const m = method.toUpperCase();
  const cls =
    m === 'GET'
      ? 'text-earth ring-earth/30 bg-earth/10'
      : m === 'POST'
      ? 'text-sunlit ring-sunlit/30 bg-sunlit/10'
      : m === 'PATCH' || m === 'PUT'
      ? 'text-white ring-white/25 bg-white/10'
      : 'text-rose-300 ring-rose-300/30 bg-rose-300/10';
  return (
    <span className={`inline-flex w-14 justify-center rounded-[3px] px-1 py-0.5 font-mono text-[0.625rem] tracking-[0.1em] ring-1 ${cls}`}>
      {m}
    </span>
  );
}

export function ModeBadge({mode}: {mode: EnforcementMode}) {
  const map = {
    off: {label: 'OFF · Baseline', cls: 'text-rose-300 ring-rose-300/30 bg-rose-300/10'},
    shadow: {label: 'Watch · Shadow', cls: 'text-sunlit ring-sunlit/30 bg-sunlit/10'},
    enforce: {label: 'ON · Enforce', cls: 'text-earth ring-earth/35 bg-earth/10'},
  };
  const info = map[mode];
  return (
    <span className={`inline-flex items-center rounded-[3px] px-2 py-0.5 font-mono text-[0.625rem] tracking-[0.14em] uppercase ring-1 ${info.cls}`}>
      {info.label}
    </span>
  );
}

export function formatTime(iso: string) {
  try {
    return new Date(iso).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit', second: '2-digit'});
  } catch {
    return iso;
  }
}
