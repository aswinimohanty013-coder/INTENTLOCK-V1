import {useEffect, useState} from 'react';
import {ArrowUp, CheckCircle2, ChevronDown, ChevronUp, Download, Eye, FileCode2, Loader2, Play, ShieldAlert, ShieldCheck, XCircle, Zap} from 'lucide-react';
import {api} from '../api';
import {modesMeta} from '../content';
import {useReveals} from '../hooks/useReveals';
import type {
  EnforcementMode,
  ProbeResult,
  Severity,
  TraceEvent,
  VerificationRun,
  WorkspaceIssue,
  WorkspaceLiveProbeItem,
  WorkspaceLiveScenario,
  WorkspaceLiveTestResult,
  WorkspaceResult,
} from '../types';
import {formatTime, SeverityBadge} from './ui';

interface Scenario {
  id: string;
  title: string;
  kind: 'attack' | 'normal' | 'burst';
  persona: string;
  method: string;
  path: string;
  body?: Record<string, unknown>;
}

const SCENARIOS: Scenario[] = [
  {id: 'bola', title: "Spy on another company's invoice", kind: 'attack', persona: 'bob', method: 'GET', path: '/target-api/invoices/INV-1001'},
  {id: 'refund', title: 'Approve a ₹50,000 refund', kind: 'attack', persona: 'support', method: 'POST', path: '/target-api/invoices/INV-1001/refund', body: {amount: 50000, reason: 'Large refund'}},
  {id: 'burst', title: 'Brute-force login 7×', kind: 'burst', persona: 'anonymous', method: 'POST', path: '/target-api/auth/login', body: {email: 'alice@novapay.io', password: 'wrong'}},
  {id: 'normal', title: 'Normal user reads own invoice', kind: 'normal', persona: 'alice', method: 'GET', path: '/target-api/invoices/INV-1001'},
  {id: 'pii', title: 'Check leaked passwords / SSN', kind: 'attack', persona: 'alice', method: 'GET', path: '/target-api/users/me'},
  {id: 'ssrf', title: 'Probe cloud metadata (SSRF)', kind: 'attack', persona: 'support', method: 'POST', path: '/target-api/webhooks/test', body: {url: 'http://169.254.169.254/latest/meta-data/'}},
  {id: 'export', title: 'Download 120 invoices', kind: 'attack', persona: 'support', method: 'GET', path: '/target-api/exports/invoices?limit=120'},
  {id: 'privesc', title: 'Promote myself to admin', kind: 'attack', persona: 'alice', method: 'PATCH', path: '/target-api/users/me', body: {display_name: 'Alice', role: 'admin', is_admin: true}},
];

type BurstAttempt = {attempt: number; status_code: number; decision: string; eval_ms: string};

function makeVerdict(s: Scenario, decision: string, status: number, burst?: BurstAttempt[]) {
  if (s.kind === 'burst' && burst) {
    const blocked = burst.filter((a) => a.status_code === 429).length;
    const warn = burst.filter((a) => a.decision === 'would_block').length;
    if (blocked > 0) return {label: `Blocked ${blocked}/${burst.length}`, msg: 'Rate limit stopped the brute-force burst (HTTP 429).', tone: 'good' as const};
    if (warn > 0) return {label: `Flagged ${warn}`, msg: 'Watch mode logged spam alerts without blocking.', tone: 'warn' as const};
    return {label: `Allowed all ${burst.length}`, msg: 'Protection is OFF — all password guesses went through.', tone: 'bad' as const};
  }
  if (s.kind === 'normal') {
    return status < 400
      ? {label: 'Allowed', msg: 'Real users keep working normally.', tone: 'good' as const}
      : {label: 'Blocked', msg: `Unexpected HTTP ${status}.`, tone: 'bad' as const};
  }
  if (decision === 'block' || decision === 'rate_limited') return {label: 'Blocked', msg: `Stopped safely with HTTP ${status}.`, tone: 'good' as const};
  if (decision === 'redact') return {label: 'Redacted', msg: 'Removed ssn & password_hash automatically.', tone: 'good' as const};
  if (decision === 'would_block' || decision === 'would_redact') return {label: 'Watch alert', msg: 'Logged only without blocking.', tone: 'warn' as const};
  return {label: 'Attack worked', msg: `HTTP ${status} succeeded while protection is OFF.`, tone: 'bad' as const};
}

function strengthLabel(score: number): {label: string; tone: string} {
  if (score >= 90) return {label: 'Hardened', tone: 'text-earth'};
  if (score >= 70) return {label: 'Strong', tone: 'text-earth'};
  if (score >= 45) return {label: 'Moderate', tone: 'text-sunlit'};
  if (score >= 25) return {label: 'Weak', tone: 'text-rose-300'};
  return {label: 'Critical risk', tone: 'text-rose-300'};
}

function countBySeverity(issues: WorkspaceIssue[]): Record<Severity, number> {
  const counts: Record<Severity, number> = {critical: 0, high: 0, medium: 0, low: 0};
  for (const iss of issues) {
    if (iss.severity in counts) counts[iss.severity] += 1;
  }
  return counts;
}

function issueKey(iss: WorkspaceIssue): string {
  return `${iss.file_path}::${iss.title}`;
}

function UploadedTargetReport({
  result,
  onJumpToUpload,
  onNotify,
}: {
  result: WorkspaceResult;
  onJumpToUpload?: () => void;
  onNotify: (type: 'success' | 'error', msg: string) => void;
}) {
  const [showDiff, setShowDiff] = useState(true);
  const [issueView, setIssueView] = useState<'fixed' | 'remaining'>('fixed');
  const [applying, setApplying] = useState(false);
  const [appliedInfo, setAppliedInfo] = useState<{written: number; backupDir: string | null} | null>(null);

  useEffect(() => {
    setAppliedInfo(null);
  }, [result.run_id]);

  const applyToFolder = async () => {
    if (!result.local_folder_path) return;
    setApplying(true);
    try {
      const applied = await api.applyLocalFolder(result.run_id);
      setAppliedInfo({written: applied.written_files.length, backupDir: applied.backup_dir});
      onNotify('success', `Applied ${applied.written_files.length} upgraded security file(s) with backup.`);
    } catch (e) {
      onNotify('error', e instanceof Error ? e.message : 'Failed to apply upgrades');
    } finally {
      setApplying(false);
    }
  };

  const downloadZip = async () => {
    try {
      const blob = await api.downloadWorkspaceZip(result);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      const safe = result.project_name.toLowerCase().replace(/[^a-z0-9-_]+/g, '-').replace(/^-|-$/g, '') || 'output';
      a.download = `${safe}-upgraded.zip`;
      a.click();
      URL.revokeObjectURL(url);
      onNotify('success', 'Downloaded upgraded security ZIP.');
    } catch (e) {
      onNotify('error', e instanceof Error ? e.message : 'ZIP download failed');
    }
  };

  const beforeScore = result.before_score;
  const afterScore = result.after_score;
  const beforeWeak = result.before_weakness_pct ?? Math.max(0, 100 - beforeScore);
  const afterWeak = result.after_weakness_pct ?? Math.max(0, 100 - afterScore);
  const delta = result.score_delta ?? afterScore - beforeScore;
  const weakDrop = Math.max(0, beforeWeak - afterWeak);

  const beforeMeta = strengthLabel(beforeScore);
  const afterMeta = strengthLabel(afterScore);

  const remainingList = result.remaining_issues_list ?? [];
  const hasExactRemaining = Array.isArray(result.remaining_issues_list);
  const remainingKeyCount = new Map<string, number>();
  for (const r of remainingList) {
    const k = issueKey(r);
    remainingKeyCount.set(k, (remainingKeyCount.get(k) ?? 0) + 1);
  }
  const fixedIssues: WorkspaceIssue[] = [];
  if (hasExactRemaining) {
    const pool = new Map(remainingKeyCount);
    for (const iss of result.issues) {
      const k = issueKey(iss);
      const cnt = pool.get(k) ?? 0;
      if (cnt > 0) {
        pool.set(k, cnt - 1);
      } else {
        fixedIssues.push(iss);
      }
    }
  }

  const beforeSev = result.severity_breakdown?.before ?? countBySeverity(result.issues);
  const afterSev = result.severity_breakdown?.after ?? countBySeverity(remainingList);
  const changedFiles = result.files.filter((f) => f.changed);
  const issuesFixedCount = hasExactRemaining ? fixedIssues.length : Math.max(0, result.issues_found - result.remaining_issues);

  return (
    <div className="mb-16 space-y-6 rounded-[8px] bg-void-2/75 p-5 ring-1 ring-earth/35 backdrop-blur sm:p-7">
      {/* Target header */}
      <div className="flex flex-col gap-4 border-b border-white/10 pb-5 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="inline-flex items-center gap-2 font-mono text-label text-earth uppercase">
            <ShieldCheck className="size-3.5" />
            Uploaded target · directed for testing
          </p>
          <h3 className="mt-2 font-display text-[clamp(1.35rem,2.6vw,2.1rem)] leading-tight text-white">
            {result.project_name}
          </h3>
          <p className="mt-1.5 font-mono text-[0.6875rem] text-dust">
            {result.local_folder_path
              ? `Folder: ${result.local_folder_path}`
              : `${result.files_scanned} uploaded file${result.files_scanned === 1 ? '' : 's'}`}
            {result.ai_status?.used
              ? ` · ${result.engine_mode} (${result.ai_status.provider}: ${result.ai_status.model})`
              : ''}
            {result.proof ? ` · Proof ${result.proof.sha256_proof}` : ''}
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          {result.local_folder_path && result.files_changed > 0 && (
            <button
              type="button"
              disabled={applying}
              onClick={applyToFolder}
              className="inline-flex items-center gap-1.5 rounded-[4px] bg-earth px-3.5 py-2 font-mono text-[0.625rem] tracking-[0.14em] text-void uppercase transition-colors hover:bg-white disabled:opacity-50"
            >
              {applying ? <Loader2 className="size-3 animate-spin" /> : <ShieldCheck className="size-3" />}
              {appliedInfo ? `Applied (${appliedInfo.written})` : 'Apply to folder'}
            </button>
          )}
          <button
            type="button"
            onClick={downloadZip}
            className="inline-flex items-center gap-1.5 rounded-[4px] bg-white px-3.5 py-2 font-mono text-[0.625rem] tracking-[0.14em] text-void uppercase transition-colors hover:bg-earth"
          >
            <Download className="size-3" />
            ZIP
          </button>
          {onJumpToUpload && (
            <button
              type="button"
              onClick={onJumpToUpload}
              className="inline-flex items-center gap-1.5 rounded-[4px] px-3.5 py-2 font-mono text-[0.625rem] tracking-[0.14em] text-regolith uppercase ring-1 ring-white/20 transition-colors hover:bg-white hover:text-void"
            >
              <ArrowUp className="size-3" />
              Change files
            </button>
          )}
        </div>
      </div>

      {appliedInfo && (
        <div className="rounded-[4px] bg-earth/10 px-4 py-3 font-mono text-[0.75rem] text-earth ring-1 ring-earth/30">
          Applied {appliedInfo.written} upgraded privacy/security file(s) to {result.local_folder_path}.
          {appliedInfo.backupDir ? ` Backup: ${appliedInfo.backupDir}` : ''}
        </div>
      )}

      {/* Before vs After Weakness Comparison */}
      <div className="grid gap-4 md:grid-cols-2">
        {/* Before */}
        <div className="brackets bg-void/90 p-5 text-white/20">
          <div className="space-y-3 text-regolith">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase">Before upgrade</span>
              <span className={`font-mono text-[0.625rem] uppercase ${beforeMeta.tone}`}>{beforeMeta.label}</span>
            </div>
            <div className="flex items-baseline justify-between gap-4">
              <div>
                <p className="font-display text-[2.5rem] leading-none tabular-nums text-rose-300">{beforeWeak}%</p>
                <p className="mt-1 font-mono text-[0.625rem] text-rose-300/80 uppercase">Security weakness / risk</p>
              </div>
              <div className="text-right">
                <p className="font-display text-[1.5rem] leading-none tabular-nums text-white/85">{beforeScore}%</p>
                <p className="mt-1 font-mono text-[0.6rem] text-dust uppercase">Strength</p>
              </div>
            </div>
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-white/10">
              <div
                className="h-full rounded-full bg-rose-400/85 transition-all duration-700"
                style={{width: `${Math.max(2, beforeWeak)}%`}}
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 font-mono text-[0.625rem] text-dust">
              <span>{result.issues_found} issue{result.issues_found === 1 ? '' : 's'} detected</span>
              <span className="flex flex-wrap gap-1.5">
                {beforeSev.critical > 0 && <span className="text-rose-300">{beforeSev.critical} crit</span>}
                {beforeSev.high > 0 && <span className="text-amber-300">{beforeSev.high} high</span>}
                {beforeSev.medium > 0 && <span className="text-sunlit">{beforeSev.medium} med</span>}
                {beforeSev.low > 0 && <span className="text-regolith/70">{beforeSev.low} low</span>}
              </span>
            </div>
          </div>
        </div>

        {/* After */}
        <div className="brackets bg-void/90 p-5 text-earth/35">
          <div className="space-y-3 text-regolith">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase">After upgrade</span>
              <span className={`font-mono text-[0.625rem] uppercase ${afterMeta.tone}`}>{afterMeta.label}</span>
            </div>
            <div className="flex items-baseline justify-between gap-4">
              <div>
                <p className={`font-display text-[2.5rem] leading-none tabular-nums ${afterWeak <= 20 ? 'text-earth' : 'text-sunlit'}`}>
                  {afterWeak}%
                </p>
                <p className="mt-1 font-mono text-[0.625rem] text-earth/80 uppercase">Remaining weakness / risk</p>
              </div>
              <div className="text-right">
                <p className="font-display text-[1.5rem] leading-none tabular-nums text-earth">{afterScore}%</p>
                <p className="mt-1 font-mono text-[0.6rem] text-dust uppercase">Strength</p>
              </div>
            </div>
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-white/10">
              <div
                className={`h-full rounded-full transition-all duration-700 ${afterWeak <= 20 ? 'bg-earth' : 'bg-sunlit'}`}
                style={{width: `${Math.max(afterWeak > 0 ? 2 : 0, afterWeak)}%`}}
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 font-mono text-[0.625rem] text-dust">
              <span>{result.remaining_issues} static issue{result.remaining_issues === 1 ? '' : 's'} remaining</span>
              <span className="flex flex-wrap gap-1.5">
                {afterSev.critical > 0 && <span className="text-rose-300">{afterSev.critical} crit</span>}
                {afterSev.high > 0 && <span className="text-amber-300">{afterSev.high} high</span>}
                {afterSev.medium > 0 && <span className="text-sunlit">{afterSev.medium} med</span>}
                {afterSev.low > 0 && <span className="text-regolith/70">{afterSev.low} low</span>}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Overall Impact Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-[4px] bg-void px-4 py-3 text-center ring-1 ring-earth/30">
          <p className="font-display text-[1.35rem] leading-none text-earth tabular-nums">
            {delta >= 0 ? `+${delta}%` : `${delta}%`}
          </p>
          <p className="mt-1.5 font-mono text-[0.6rem] tracking-[0.12em] text-dust uppercase">
            {weakDrop > 0 ? `-${weakDrop}% weakness` : 'Score change'}
          </p>
        </div>
        <div className="rounded-[4px] bg-void px-4 py-3 text-center ring-1 ring-white/10">
          <p className="font-display text-[1.35rem] leading-none text-white tabular-nums">{issuesFixedCount}</p>
          <p className="mt-1.5 font-mono text-[0.6rem] tracking-[0.12em] text-dust uppercase">Auto-fixed</p>
        </div>
        <div className="rounded-[4px] bg-void px-4 py-3 text-center ring-1 ring-white/10">
          <p className="font-display text-[1.35rem] leading-none text-white tabular-nums">
            {result.files_changed}/{result.files_scanned}
          </p>
          <p className="mt-1.5 font-mono text-[0.6rem] tracking-[0.12em] text-dust uppercase">Files changed</p>
        </div>
        <div className="rounded-[4px] bg-void px-4 py-3 text-center ring-1 ring-white/10">
          <p className="font-display text-[1.35rem] leading-none text-earth tabular-nums">
            {result.proof && result.proof.syntax_checked > 0
              ? `${result.proof.syntax_passed}/${result.proof.syntax_checked}`
              : 'OK'}
          </p>
          <p className="mt-1.5 font-mono text-[0.6rem] tracking-[0.12em] text-dust uppercase">Syntax verified</p>
        </div>
      </div>

      {/* Honest prompt + guard note */}
      <div className="rounded-[4px] bg-void px-4 py-3 text-[0.75rem] text-regolith/80 ring-1 ring-white/10 space-y-1.5">
        <p>
          <span className="font-mono text-[0.625rem] tracking-[0.12em] text-earth uppercase">Prompt:</span>{' '}
          “{result.goal}”
        </p>
        {result.proof?.guard_attached && result.remaining_issues > 0 && (
          <p className="text-dust">
            Remaining static findings on original handler lines are enforced at runtime by{' '}
            <span className="font-mono text-earth">intentlock_guard.py</span> (headers, rate limit, export/refund caps, and secret redaction) — review route auth before production deploy.
          </p>
        )}
      </div>

      {/* What changed: file-by-file + unified diff */}
      <div className="grid gap-6 lg:grid-cols-12">
        <div className="space-y-3 lg:col-span-6">
          <p className="font-mono text-label text-earth uppercase">
            What changed ({changedFiles.length} file{changedFiles.length === 1 ? '' : 's'})
          </p>
          {changedFiles.length === 0 ? (
            <p className="rounded-[4px] bg-void p-4 font-mono text-[0.75rem] text-dust ring-1 ring-white/10">
              No file edits were needed — uploaded files already passed checks.
            </p>
          ) : (
            <div className="max-h-72 divide-y divide-white/10 overflow-y-auto rounded-[4px] bg-void px-4 ring-1 ring-white/10">
              {changedFiles.map((f) => (
                <div key={f.path} className="py-3 text-[0.8125rem]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex min-w-0 items-center gap-2 font-mono text-[0.75rem] text-white">
                      <FileCode2 className="size-3.5 shrink-0 text-earth" />
                      <span className="truncate">{f.path}</span>
                    </span>
                    <span className="shrink-0 rounded-[3px] bg-earth/10 px-2 py-0.5 font-mono text-[0.58rem] text-earth uppercase">
                      {f.syntax_status}
                    </span>
                  </div>
                  <ul className="mt-1.5 space-y-1 text-[0.75rem] text-dust">
                    {f.changes.map((c, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <CheckCircle2 className="mt-0.5 size-3 shrink-0 text-earth" />
                        <span>{c}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Fixed vs Remaining issues */}
        <div className="space-y-3 lg:col-span-6">
          <div className="flex items-center justify-between gap-2">
            <p className="font-mono text-label text-regolith/75 uppercase">Security breakdown</p>
            <div className="inline-flex rounded-[4px] bg-void p-0.5 ring-1 ring-white/10">
              <button
                type="button"
                onClick={() => setIssueView('fixed')}
                className={`rounded-[3px] px-2.5 py-1 font-mono text-[0.58rem] tracking-[0.12em] uppercase transition-colors ${
                  issueView === 'fixed' ? 'bg-earth text-void' : 'text-regolith/70 hover:text-white'
                }`}
              >
                Fixed ({issuesFixedCount})
              </button>
              <button
                type="button"
                onClick={() => setIssueView('remaining')}
                className={`rounded-[3px] px-2.5 py-1 font-mono text-[0.58rem] tracking-[0.12em] uppercase transition-colors ${
                  issueView === 'remaining' ? 'bg-white text-void' : 'text-regolith/70 hover:text-white'
                }`}
              >
                Remaining ({result.remaining_issues})
              </button>
            </div>
          </div>

          <div className="max-h-72 divide-y divide-white/10 overflow-y-auto rounded-[4px] bg-void px-4 ring-1 ring-white/10">
            {issueView === 'fixed' ? (
              fixedIssues.length === 0 ? (
                <p className="py-6 font-mono text-[0.75rem] text-dust">
                  {issuesFixedCount > 0
                    ? `${issuesFixedCount} issue(s) resolved during upgrade.`
                    : 'No automatic static-line removals — check generated intentlock_guard.py.'}
                </p>
              ) : (
                fixedIssues.map((iss, i) => (
                  <div key={i} className="flex items-start justify-between gap-3 py-3 text-[0.75rem]">
                    <div className="flex min-w-0 items-start gap-2">
                      <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-earth" />
                      <div className="min-w-0">
                        <p className="text-white">{iss.title}</p>
                        <p className="mt-0.5 font-mono text-[0.625rem] text-dust">
                          {iss.file_path}:{iss.line}
                        </p>
                      </div>
                    </div>
                    <SeverityBadge severity={iss.severity} />
                  </div>
                ))
              )
            ) : remainingList.length === 0 ? (
              <p className="py-6 font-mono text-[0.75rem] text-earth">
                Zero static issues remaining.
              </p>
            ) : (
              remainingList.map((iss, i) => (
                <div key={i} className="flex items-start justify-between gap-3 py-3 text-[0.75rem]">
                  <div className="flex min-w-0 items-start gap-2">
                    <ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-sunlit" />
                    <div className="min-w-0">
                      <p className="text-white">{iss.title}</p>
                      <p className="mt-0.5 font-mono text-[0.625rem] text-dust">
                        {iss.file_path}:{iss.line} · {iss.fix}
                      </p>
                    </div>
                  </div>
                  <SeverityBadge severity={iss.severity} />
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Expandable diff preview */}
      {result.combined_diff && (
        <div>
          <button
            type="button"
            onClick={() => setShowDiff((v) => !v)}
            className="inline-flex items-center gap-1.5 font-mono text-[0.625rem] tracking-[0.14em] text-earth uppercase hover:text-white"
          >
            {showDiff ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
            {showDiff ? 'Hide exact code diff' : 'Show exact code diff'}
          </button>
          {showDiff && (
            <pre className="mt-3 max-h-80 overflow-auto rounded-[4px] bg-void p-4 font-mono text-[0.6875rem] leading-5 ring-1 ring-white/10">
              {result.combined_diff.split('\n').map((line, i) => {
                const cls =
                  line.startsWith('+') && !line.startsWith('+++')
                    ? 'bg-earth/12 text-earth'
                    : line.startsWith('-') && !line.startsWith('---')
                    ? 'bg-rose-300/12 text-rose-300'
                    : line.startsWith('@@') || line.startsWith('---') || line.startsWith('+++')
                    ? 'text-sunlit'
                    : 'text-regolith/75';
                return (
                  <div key={i} className={`-mx-4 px-4 ${cls}`}>
                    {line || ' '}
                  </div>
                );
              })}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}

/**
 * Compact live demo: shows any uploaded file/folder test report directly above
 * the interactive NovaPay OFF/Watch/ON simulator.
 */
export function DemoSection({
  mode,
  busy,
  latestRun,
  baselineRun,
  enforcedRun,
  traces,
  uploadedResult,
  onJumpToUpload,
  onModeChange,
  onScan,
  onProtectAndRescan,
  onTracesChange,
  onNotify,
}: {
  mode: EnforcementMode;
  busy: boolean;
  latestRun: VerificationRun | null;
  baselineRun: VerificationRun | null;
  enforcedRun: VerificationRun | null;
  traces: TraceEvent[];
  uploadedResult?: WorkspaceResult | null;
  onJumpToUpload?: () => void;
  onModeChange: (next: EnforcementMode) => void;
  onScan: () => void;
  onProtectAndRescan: () => void;
  onTracesChange: (traces: TraceEvent[]) => void;
  onNotify: (type: 'success' | 'error' | 'info', msg: string) => void;
}) {
  const ref = useReveals<HTMLElement>();
  const [targetSource, setTargetSource] = useState<'uploaded' | 'novapay'>(uploadedResult ? 'uploaded' : 'novapay');
  const [showChecks, setShowChecks] = useState(false);
  const [showAllAttacks, setShowAllAttacks] = useState(false);
  const [sendingId, setSendingId] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<{
    scenario: Scenario;
    status: number;
    decision: string;
    evalMs: string;
    burst?: BurstAttempt[];
  } | null>(null);

  // Uploaded target live mirror state (isolated from NovaPay)
  const [wsMode, setWsMode] = useState<EnforcementMode>('enforce');
  const [wsBusy, setWsBusy] = useState(false);
  const [wsOffRun, setWsOffRun] = useState<WorkspaceLiveTestResult | null>(null);
  const [wsOnRun, setWsOnRun] = useState<WorkspaceLiveTestResult | null>(null);
  const [wsLiveRun, setWsLiveRun] = useState<WorkspaceLiveTestResult | null>(null);
  const [wsLastProbe, setWsLastProbe] = useState<{
    scenario: WorkspaceLiveScenario;
    status: number;
    decision: string;
    evalMs: string;
    burst?: BurstAttempt[];
  } | null>(null);

  // Auto-switch target view to the uploaded project without auto-running scans
  useEffect(() => {
    if (!uploadedResult) return;
    setTargetSource('uploaded');
    setWsOffRun(null);
    setWsOnRun(null);
    setWsLiveRun(null);
    setWsLastProbe(null);
    setShowChecks(false);
    setShowAllAttacks(false);
    setWsMode('enforce');
  }, [uploadedResult?.run_id]);

  const usingUploaded = Boolean(uploadedResult && targetSource === 'uploaded');

  const handleWsModeChange = async (next: EnforcementMode) => {
    if (!uploadedResult) return;
    setWsMode(next);
    setWsBusy(true);
    try {
      const res = await api.workspaceLiveTest({run_id: uploadedResult.run_id, mode: next});
      setWsLiveRun(res);
      if (next === 'off') setWsOffRun(res);
      if (next === 'enforce') setWsOnRun(res);
      setWsLastProbe(null);
      onNotify(
        next === 'enforce' ? 'success' : 'info',
        `${uploadedResult.project_name}: ${next.toUpperCase()} (${res.score}% — ${res.passed}/${res.total_probes} passed).`,
      );
    } catch (e) {
      onNotify('error', e instanceof Error ? e.message : 'Could not run uploaded target live test');
    } finally {
      setWsBusy(false);
    }
  };

  const runWsScenario = async (s: WorkspaceLiveScenario) => {
    if (!uploadedResult) return;
    setSendingId(s.id);
    try {
      const res = await api.workspaceLiveProbe({
        run_id: uploadedResult.run_id,
        mode: wsMode,
        scenario_id: s.id,
      });
      setWsLastProbe({
        scenario: res.scenario,
        status: res.status_code,
        decision: res.decision,
        evalMs: res.eval_ms,
        burst: res.attempts ?? undefined,
      });
    } catch (e) {
      onNotify('error', e instanceof Error ? e.message : 'Live probe failed');
    } finally {
      setSendingId(null);
    }
  };

  const runScenario = async (s: Scenario) => {
    setSendingId(s.id);
    try {
      if (s.kind === 'burst') {
        const res = await api.playgroundBurst({persona: s.persona, method: s.method, path: s.path, body: s.body ?? null, count: 7});
        setLastResult({
          scenario: s,
          status: res.statuses[res.statuses.length - 1] ?? 200,
          decision: res.blocked_count > 0 ? 'rate_limited' : res.would_block_count > 0 ? 'would_block' : 'allow',
          evalMs: res.attempts[res.attempts.length - 1]?.eval_ms || '0',
          burst: res.attempts,
        });
        onTracesChange(res.traces);
      } else {
        const res = await api.playgroundSend({persona: s.persona, method: s.method, path: s.path, body: s.body ?? null});
        setLastResult({
          scenario: s,
          status: res.status_code,
          decision: res.headers['x-intentlock-decision'] || 'allow',
          evalMs: res.headers['x-intentlock-eval-ms'] || '0',
        });
        onTracesChange(res.traces);
      }
    } catch (e) {
      onNotify('error', e instanceof Error ? e.message : 'Request failed');
    } finally {
      setSendingId(null);
    }
  };

  const activeMode = usingUploaded ? wsMode : mode;
  const activeBusy = usingUploaded ? wsBusy : busy;
  const activeScore = usingUploaded ? wsLiveRun?.score ?? null : latestRun?.score ?? null;
  const activePassed = usingUploaded ? wsLiveRun?.passed ?? 0 : latestRun?.passed ?? 0;
  const activeTotal = usingUploaded ? wsLiveRun?.total_probes ?? 0 : latestRun?.total_probes ?? 0;
  const activeFailed = usingUploaded ? wsLiveRun?.failed ?? 0 : latestRun?.failed ?? 0;
  const activeOffScore = usingUploaded ? wsOffRun?.score ?? null : baselineRun?.score ?? null;
  const activeOnScore = usingUploaded ? wsOnRun?.score ?? null : enforcedRun?.score ?? null;
  const isClean = activeScore !== null && activeFailed === 0;
  const hasFailures = activeScore !== null && activeFailed > 0;

  const activeScenarios: Scenario[] = usingUploaded
    ? (wsLiveRun?.scenarios ?? []).map((s) => ({
        id: s.id,
        title: s.title,
        kind: s.kind,
        persona: s.persona,
        method: s.method,
        path: s.path,
        body: s.body ?? undefined,
      }))
    : SCENARIOS;
  const visibleScenarios = showAllAttacks ? activeScenarios : activeScenarios.slice(0, 4);

  const activeProbe: {
    scenario: Scenario;
    status: number;
    decision: string;
    evalMs: string;
    burst?: BurstAttempt[];
  } | null = usingUploaded
    ? wsLastProbe
      ? {
          ...wsLastProbe,
          scenario: {
            id: wsLastProbe.scenario.id,
            title: wsLastProbe.scenario.title,
            kind: wsLastProbe.scenario.kind,
            persona: wsLastProbe.scenario.persona,
            method: wsLastProbe.scenario.method,
            path: wsLastProbe.scenario.path,
            body: wsLastProbe.scenario.body ?? undefined,
          },
        }
      : null
    : lastResult;
  const verdict = activeProbe ? makeVerdict(activeProbe.scenario, activeProbe.decision, activeProbe.status, activeProbe.burst) : null;

  const activeChecks: Array<{probe_id: string; title: string; status: 'pass' | 'fail'; actual: string}> = usingUploaded
    ? (wsLiveRun?.results ?? []).map((r: WorkspaceLiveProbeItem) => ({
        probe_id: r.probe_id,
        title: r.title,
        status: r.status,
        actual: `${r.actual} · ${r.eval_ms} ms`,
      }))
    : (latestRun?.results ?? []).map((r: ProbeResult) => ({
        probe_id: r.probe_id,
        title: r.title,
        status: r.status === 'pass' ? 'pass' : 'fail',
        actual: r.actual,
      }));

  return (
    <section
      ref={ref}
      id="demo"
      aria-labelledby="demo-title"
      className="relative overflow-hidden border-t border-white/10 bg-void px-4 py-24 sm:px-6 md:px-[6vw] md:py-32"
    >
      {/* Rising Earth sliver glow bookend */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -bottom-[60vw] left-1/2 size-[88vw] -translate-x-1/2 rounded-full bg-[radial-gradient(circle_at_50%_30%,rgba(111,182,255,0.3),rgba(111,182,255,0.04)_55%,transparent_70%)]"
      />

      <div className="relative">
        {uploadedResult && (
          <UploadedTargetReport result={uploadedResult} onJumpToUpload={onJumpToUpload} onNotify={onNotify} />
        )}

        <div id="live-target" className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div className="max-w-xl">
            <p className="font-mono text-label text-earth uppercase">
              {usingUploaded ? `Live test · ${uploadedResult!.project_name}` : 'Built-in sample · NovaPay'}
            </p>
            <h2 id="demo-title" className="mt-3 font-display text-display text-white">
              Test it live.
            </h2>
            <p className="mt-3 text-body text-regolith/70">
              {usingUploaded
                ? `Testing the routes and policy compiled from ${uploadedResult!.project_name} in isolated OFF / Watch / ON mode (sub-millisecond checks).`
                : 'Upload a file or folder above to test your own project, or try the built-in sample below.'}
            </p>
          </div>
          {uploadedResult && (
            <div className="inline-flex w-fit rounded-[4px] bg-void-2 p-1 ring-1 ring-white/10">
              <button
                type="button"
                onClick={() => {
                  setTargetSource('uploaded');
                  setShowChecks(false);
                }}
                className={`rounded-[3px] px-3 py-1.5 font-mono text-[0.625rem] tracking-[0.12em] uppercase transition-colors ${
                  targetSource === 'uploaded' ? 'bg-earth text-void' : 'text-regolith/70 hover:text-white'
                }`}
              >
                {uploadedResult.project_name}
              </button>
              <button
                type="button"
                onClick={() => {
                  setTargetSource('novapay');
                  setShowChecks(false);
                }}
                className={`rounded-[3px] px-3 py-1.5 font-mono text-[0.625rem] tracking-[0.12em] uppercase transition-colors ${
                  targetSource === 'novapay' ? 'bg-white text-void' : 'text-regolith/70 hover:text-white'
                }`}
              >
                Sample API
              </button>
            </div>
          )}
        </div>

        {/* Compact 3 orbit-ring mode cards */}
        <ol className="mt-10 grid gap-4 md:grid-cols-3">
          {modesMeta.map((m, i) => {
            const active = activeMode === m.mode;
            return (
              <li
                key={m.mode}
                style={{transitionDelay: `${i * 70}ms`}}
                className={`group relative flex flex-col overflow-hidden rounded-[8px] p-6 ring-1 transition-[transform,box-shadow] duration-500 hover:-translate-y-1 ${
                  active ? 'bg-void-2 ring-earth/70' : 'bg-void-2/60 ring-white/10 hover:ring-white/25'
                }`}
              >
                <svg
                  aria-hidden="true"
                  viewBox="0 0 200 200"
                  className="absolute -top-12 -right-12 size-44 text-white/10 transition-transform duration-[1.2s] group-hover:rotate-45"
                >
                  {Array.from({length: m.orbits}, (_, k) => (
                    <ellipse
                      key={k}
                      cx="100"
                      cy="100"
                      rx={38 + k * 18}
                      ry={17 + k * 8}
                      fill="none"
                      stroke="currentColor"
                      transform={`rotate(${-20 + k * 14} 100 100)`}
                    />
                  ))}
                  <circle cx="100" cy="100" r="7" fill="currentColor" />
                </svg>

                <span className="font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase">{m.name}</span>
                <p className="mt-2 font-display text-[2.25rem] leading-none text-white">{m.label}</p>
                <ul className="mt-4 space-y-1.5 text-[0.8125rem] text-regolith/75">
                  {m.lines.map((l) => (
                    <li key={l} className="flex items-center gap-2">
                      <span className="size-1 rounded-full bg-earth" aria-hidden="true" />
                      {l}
                    </li>
                  ))}
                </ul>
                <button
                  type="button"
                  disabled={activeBusy || active}
                  onClick={() => (usingUploaded ? handleWsModeChange(m.mode) : onModeChange(m.mode))}
                  className={`mt-6 rounded-[4px] px-4 py-2.5 font-mono text-[0.625rem] tracking-[0.14em] uppercase transition-colors disabled:cursor-default ${
                    active
                      ? 'bg-earth/15 text-earth ring-1 ring-earth/40'
                      : m.featured
                      ? 'bg-earth text-void hover:bg-white'
                      : 'text-white ring-1 ring-white/25 hover:bg-white hover:text-void'
                  }`}
                >
                  {active ? 'Active' : m.cta}
                </button>
              </li>
            );
          })}
        </ol>

        {/* Clean 2-col Scan + Attack Try */}
        <div className="mt-10 grid gap-8 lg:grid-cols-12">
          {/* Left: Scan & score */}
          <div className="brackets flex flex-col justify-between gap-6 bg-void-2/80 p-6 text-white/25 backdrop-blur lg:col-span-5">
            <div className="text-regolith">
              <p className="font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase">
                {usingUploaded ? `Live probe score · ${uploadedResult!.project_name}` : 'Auto scan score'}
              </p>
              <div className="mt-3 flex items-baseline gap-4">
                <span className={`font-display text-[3rem] leading-none tabular-nums ${isClean ? 'text-earth' : hasFailures ? 'text-rose-300' : 'text-white/50'}`}>
                  {activeScore !== null ? `${activeScore}%` : '—'}
                </span>
                {activeScore !== null && (
                  <span className="font-mono text-[0.6875rem] text-dust">
                    {activePassed}/{activeTotal} passed
                  </span>
                )}
              </div>

              {activeOffScore !== null && activeOnScore !== null && (
                <div className="mt-4 flex gap-5 font-mono text-[0.6875rem]">
                  <span className="text-rose-300">OFF: {activeOffScore}%</span>
                  <span className="text-earth">ON: {activeOnScore}%</span>
                </div>
              )}
            </div>

            <div className="flex flex-wrap gap-2.5 text-regolith">
              {hasFailures ? (
                <button
                  type="button"
                  disabled={activeBusy}
                  onClick={() => (usingUploaded ? handleWsModeChange('enforce') : onProtectAndRescan())}
                  className="inline-flex flex-1 items-center justify-center gap-2 rounded-[4px] bg-earth px-5 py-3 font-mono text-[0.6875rem] tracking-[0.14em] text-void uppercase hover:bg-white disabled:opacity-50"
                >
                  {activeBusy ? <Loader2 className="size-3.5 animate-spin" /> : <Zap className="size-3.5" />}
                  Turn ON &amp; re-scan
                </button>
              ) : (
                <button
                  type="button"
                  disabled={activeBusy}
                  onClick={() => (usingUploaded ? handleWsModeChange(wsMode) : onScan())}
                  className="inline-flex flex-1 items-center justify-center gap-2 rounded-[4px] bg-white px-5 py-3 font-mono text-[0.6875rem] tracking-[0.14em] text-void uppercase hover:bg-earth disabled:opacity-50"
                >
                  {activeBusy ? <Loader2 className="size-3.5 animate-spin" /> : <Play className="size-3.5 fill-current" />}
                  {activeScore !== null ? 'Re-scan' : 'Scan now'}
                </button>
              )}

              {activeChecks.length > 0 && (
                <button
                  type="button"
                  onClick={() => setShowChecks((v) => !v)}
                  className="inline-flex items-center gap-1 rounded-[4px] px-3 py-3 font-mono text-[0.625rem] tracking-[0.14em] text-regolith/75 uppercase ring-1 ring-white/20 hover:text-white"
                >
                  {showChecks ? 'Hide' : 'Checks'}
                  {showChecks ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
                </button>
              )}
            </div>
          </div>

          {/* Right: Quick attack triggers + verdict */}
          <div className="space-y-4 lg:col-span-7">
            <div className="grid gap-2.5 sm:grid-cols-2">
              {visibleScenarios.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  disabled={sendingId !== null}
                  onClick={() => {
                    if (usingUploaded) {
                      const raw = wsLiveRun?.scenarios.find((item) => item.id === s.id);
                      if (raw) runWsScenario(raw);
                    } else {
                      runScenario(s);
                    }
                  }}
                  className="flex items-center justify-between gap-3 rounded-[4px] bg-void-2/70 px-4 py-3.5 text-left ring-1 ring-white/10 transition-colors hover:ring-earth/50 disabled:opacity-50"
                >
                  <span className="truncate text-[0.875rem] font-medium text-white">{s.title}</span>
                  {sendingId === s.id ? (
                    <Loader2 className="size-3.5 shrink-0 animate-spin text-earth" />
                  ) : (
                    <span className={`shrink-0 font-mono text-[0.625rem] uppercase ${s.kind === 'normal' ? 'text-earth' : 'text-dust'}`}>
                      {s.kind === 'normal' ? 'Safe →' : 'Try →'}
                    </span>
                  )}
                </button>
              ))}
            </div>

            <div className="flex items-center justify-between">
              {activeScenarios.length > 4 && (
                <button
                  type="button"
                  onClick={() => setShowAllAttacks((v) => !v)}
                  className="font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase hover:text-white"
                >
                  {showAllAttacks ? 'Show fewer' : `Show ${activeScenarios.length - 4} more tests`}
                </button>
              )}
              {!usingUploaded && traces.length > 0 && (
                <span className="font-mono text-[0.625rem] text-dust">
                  Last: {formatTime(traces[0].timestamp)}
                </span>
              )}
            </div>

            {verdict && activeProbe && (
              <div className="flex items-start justify-between gap-4 rounded-[6px] bg-void-2/85 p-4 ring-1 ring-white/15 backdrop-blur">
                <div className="flex items-start gap-3">
                  {verdict.tone === 'good' ? (
                    <ShieldCheck className="mt-0.5 size-5 shrink-0 text-earth" />
                  ) : verdict.tone === 'warn' ? (
                    <Eye className="mt-0.5 size-5 shrink-0 text-sunlit" />
                  ) : (
                    <ShieldAlert className="mt-0.5 size-5 shrink-0 text-rose-300" />
                  )}
                  <div>
                    <p className={`font-mono text-[0.625rem] tracking-[0.14em] uppercase ${verdict.tone === 'good' ? 'text-earth' : verdict.tone === 'warn' ? 'text-sunlit' : 'text-rose-300'}`}>
                      {verdict.label}
                    </p>
                    <p className="mt-1 text-[0.875rem] text-white">{verdict.msg}</p>
                  </div>
                </div>
                <span className="shrink-0 font-mono text-[0.625rem] text-dust tabular-nums">
                  HTTP {activeProbe.status} · {activeProbe.evalMs} ms
                </span>
              </div>
            )}
          </div>
        </div>

        {/* Collapsible full probe check ledger */}
        {showChecks && activeChecks.length > 0 && (
          <div className="mt-8 max-h-72 divide-y divide-white/10 overflow-y-auto border-y border-white/10 bg-void-2/50 px-4">
            {activeChecks.map((r) => {
              const pass = r.status === 'pass';
              return (
                <div key={r.probe_id} className="flex items-center justify-between gap-4 py-3 text-[0.8125rem]">
                  <span className="flex min-w-0 items-center gap-2.5 text-white">
                    {pass ? <CheckCircle2 className="size-4 shrink-0 text-earth" /> : <XCircle className="size-4 shrink-0 text-rose-300" />}
                    <span className="truncate">{r.title}</span>
                  </span>
                  <span className={`shrink-0 font-mono text-[0.6875rem] ${pass ? 'text-earth' : 'text-rose-300'}`}>
                    {r.actual}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
