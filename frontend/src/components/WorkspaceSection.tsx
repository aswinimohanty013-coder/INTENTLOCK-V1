import {useRef, useState, type DragEvent} from 'react';
import {AlertCircle, Check, Copy, Download, FileCode2, FolderUp, Loader2, ShieldCheck, Sparkles, Upload, X} from 'lucide-react';
import {api} from '../api';
import {useReveals} from '../hooks/useReveals';
import type {
  PolicyDocument,
  WorkspaceAiStatus,
  WorkspaceEngineMode,
  WorkspaceFileInput,
  WorkspaceResult,
} from '../types';
import {SeverityBadge} from './ui';

const IGNORED_DIRS = ['node_modules/', '.git/', 'dist/', 'build/', '__pycache__/', '.venv/', 'venv/', '.next/'];
const ALLOWED_EXT = ['.py', '.js', '.mjs', '.cjs', '.ts', '.json', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.conf', '.rules', '.rego', '.sql', '.tf', '.hcl', '.xml', '.md', '.env'];
const ACCEPT_ATTR = '.env,.rules,.rego,.conf,.json,.yaml,.yml,.toml,.ini,.cfg,.py,.js,.mjs,.cjs,.ts,.sql,.tf,.hcl,.xml,.md';

const EXACT_SECURITY_FILENAMES = new Set([
  '.env',
  '.htaccess',
  '.gitignore',
  '.dockerignore',
  '_headers',
  'security.md',
  'privacy.md',
  'privacy-policy.md',
  'privacy_policy.md',
  'codeowners',
  'nginx.conf',
  'apache.conf',
  'caddyfile',
  'haproxy.cfg',
  'firestore.rules',
  'storage.rules',
  'firebase.json',
  'vercel.json',
  'netlify.toml',
  'wrangler.toml',
  'cors.json',
  'cors.yaml',
  'cors.yml',
  'csp.json',
  'headers.json',
  'openapi.json',
  'openapi.yaml',
  'openapi.yml',
  'swagger.json',
  'swagger.yaml',
  'swagger.yml',
  'settings.py',
]);

const SECURITY_KEYWORDS = [
  'auth', 'oauth', 'jwt', 'token', 'session', 'cookie', 'rbac', 'acl', 'role', 'permission', 'perm',
  'policy', 'policies', 'security', 'privacy', 'gdpr', 'pii', 'redact', 'sanitize', 'crypto', 'encrypt',
  'decrypt', 'secret', 'cred', 'credential', 'vault', 'guard', 'middleware', 'firewall', 'waf', 'cors',
  'csp', 'helmet', 'ratelimit', 'rate_limit', 'rate-limit', 'throttle', 'webhook', 'ssrf', 'csrf', 'xss',
  'audit', 'compliance', 'access', 'tenant', 'iam', 'intentlock',
];

const MAX_FILES = 60;
const MAX_BYTES = 180_000;

const QUICK_GOALS = [
  'Limit login to 3 tries/min, cap refunds at 5000, hide email & ssn, block wildcard CORS',
  'Only admins can delete users, cap exports at 15 rows',
  'Hide password_hash, ssn, phone & api_key',
  'Require auth except /health, hide ssn & password_hash, block wildcard CORS',
];

const SAMPLE_FILES: WorkspaceFileInput[] = [
  {
    path: 'security/auth_policy_api.py',
    content: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import httpx

app = FastAPI(title="Shop Auth & Security")
DEBUG = True

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.get("/admin/secrets")
async def admin_secrets():
    return {"api_key": "sk_live_example_123456", "password_hash": "$2b$12$demo"}

@app.get("/invoices/{invoice_id}")
async def get_invoice(invoice_id: str):
    return {"invoice_id": invoice_id, "ssn": "123-45-6789"}

@app.post("/auth/login")
async def login(email: str, password: str):
    return {"ok": True}

@app.post("/webhooks/test")
async def send_webhook(url: str):
    return httpx.post(url, verify=False).text
`,
  },
];

function isSecurityPrivacyFile(path: string, size: number): {ok: boolean; reason?: string} {
  if (size > MAX_BYTES) return {ok: false, reason: 'Over 180 KB'};
  const normalized = path.replace(/\\/g, '/').replace(/^\/+/, '').toLowerCase();
  if (IGNORED_DIRS.some((d) => normalized.includes(`/${d}`) || normalized.startsWith(d))) {
    return {ok: false, reason: 'Ignored folder'};
  }
  const filename = normalized.split('/').pop() || normalized;
  if (filename.startsWith('.env.') || EXACT_SECURITY_FILENAMES.has(filename)) {
    return {ok: true};
  }
  const dot = filename.lastIndexOf('.');
  const ext = dot !== -1 ? filename.slice(dot) : '';
  if (!ALLOWED_EXT.includes(ext)) {
    return {ok: false, reason: 'Not a security/privacy file'};
  }
  if (ext === '.md') {
    return ['security', 'privacy', 'gdpr', 'compliance', 'policy', 'threat', 'audit'].some((k) => filename.includes(k))
      ? {ok: true}
      : {ok: false, reason: 'Only security/privacy docs allowed'};
  }
  if (ext === '.rules' || ext === '.rego' || ext === '.env') {
    return {ok: true};
  }
  if (SECURITY_KEYWORDS.some((k) => normalized.includes(k))) {
    return {ok: true};
  }
  return {ok: false, reason: 'Not a security/privacy file'};
}

async function readFilteredFiles(
  list: FileList,
): Promise<{accepted: WorkspaceFileInput[]; skipped: string[]}> {
  const accepted: WorkspaceFileInput[] = [];
  const skipped: string[] = [];

  for (const file of Array.from(list)) {
    const relPath = ((file as File & {webkitRelativePath?: string}).webkitRelativePath || file.name).replace(/\\/g, '/');
    const normalized = relPath.toLowerCase();
    if (IGNORED_DIRS.some((d) => normalized.includes(`/${d}`) || normalized.startsWith(d))) {
      continue;
    }
    const check = isSecurityPrivacyFile(relPath, file.size);
    if (!check.ok || accepted.length >= MAX_FILES) {
      skipped.push(file.name);
      continue;
    }
    try {
      const content = await file.text();
      if (content.includes('\u0000')) {
        skipped.push(file.name);
        continue;
      }
      accepted.push({path: relPath, content});
    } catch {
      skipped.push(file.name);
    }
  }
  return {accepted, skipped};
}

/**
 * Simple step-by-step workspace: upload security/privacy files, say what to do,
 * run the upgrade, and check the results.
 */
export function WorkspaceSection({
  aiStatus,
  onPolicySynced,
  onWorkspaceResult,
  onNotify,
}: {
  aiStatus: WorkspaceAiStatus;
  onPolicySynced: (policy: PolicyDocument, yaml: string) => void;
  onWorkspaceResult?: (result: WorkspaceResult) => void;
  onNotify: (type: 'success' | 'error' | 'info', msg: string) => void;
}) {
  const ref = useReveals<HTMLElement>();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  const [files, setFiles] = useState<WorkspaceFileInput[]>([]);
  const [skippedNames, setSkippedNames] = useState<string[]>([]);
  const [folderPath, setFolderPath] = useState('');
  const [projectName, setProjectName] = useState('My Project');
  const [goal, setGoal] = useState('Secure & fix all bugs');
  const [engineMode, setEngineMode] = useState<WorkspaceEngineMode>('offline');
  const [aiConsent, setAiConsent] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState(false);
  const [applying, setApplying] = useState(false);
  const [appliedInfo, setAppliedInfo] = useState<{written: number; backupDir: string | null} | null>(null);
  const [result, setResult] = useState<WorkspaceResult | null>(null);
  const [tab, setTab] = useState<'summary' | 'diff' | 'files' | 'policy'>('summary');
  const [activeFileIdx, setActiveFileIdx] = useState(0);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const ingestFiles = async (list: FileList | null) => {
    if (!list || !list.length) return;
    const {accepted, skipped} = await readFilteredFiles(list);
    setSkippedNames(skipped);

    if (!accepted.length) {
      onNotify('error', 'Only security & privacy files are allowed (.env, auth/policy/privacy/middleware, rules, nginx.conf, OpenAPI).');
      return;
    }
    const first = accepted[0].path;
    if (first.includes('/')) {
      setProjectName(first.split('/')[0]);
    }
    setFiles((prev) => {
      const merged = new Map(prev.map((f) => [f.path, f]));
      accepted.forEach((f) => merged.set(f.path, f));
      return Array.from(merged.values()).slice(0, MAX_FILES);
    });
    setResult(null);
    onNotify(
      skipped.length ? 'info' : 'success',
      skipped.length
        ? `Loaded ${accepted.length} security/privacy file(s). Skipped ${skipped.length} non-security file(s).`
        : `Loaded ${accepted.length} security/privacy file(s).`,
    );
  };

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    await ingestFiles(e.dataTransfer.files);
  };

  const loadSample = () => {
    setFiles(SAMPLE_FILES);
    setSkippedNames([]);
    setProjectName('Shop Security');
    setGoal('Secure & fix all bugs');
    setResult(null);
    onNotify('info', 'Loaded sample security file — click Run upgrade.');
  };

  const runUpgrade = async () => {
    const trimmedPath = folderPath.trim();
    if (!trimmedPath && !files.length) {
      onNotify('info', 'Enter a project folder path or upload files first (or click Try sample).');
      return;
    }
    if (engineMode !== 'offline' && !aiConsent) {
      onNotify('info', 'Check the consent box before sending files to the AI provider.');
      return;
    }
    setBusy(true);
    setAppliedInfo(null);
    try {
      const res = trimmedPath
        ? await api.processLocalFolder({
            folder_path: trimmedPath,
            goal: goal.trim(),
            mode: engineMode,
            ai_consent: aiConsent,
          })
        : await api.processWorkspace({
            project_name: projectName.trim() || 'My Project',
            goal: goal.trim(),
            mode: engineMode,
            ai_consent: aiConsent,
            files,
          });
      setResult(res);
      setActiveFileIdx(Math.max(0, res.files.findIndex((f) => f.changed)));
      setTab('summary');
      onPolicySynced(res.policy, res.policy_yaml);
      onWorkspaceResult?.(res);
      if (res.ai_status?.fallback_reason) {
        onNotify('info', res.ai_status.fallback_reason);
      } else {
        onNotify(
          'success',
          `Scanned ${res.files_scanned} privacy/security file(s) and upgraded ${res.files_changed}. Other files left untouched.`,
        );
      }
    } catch (e) {
      onNotify('error', e instanceof Error ? e.message : 'Could not process folder');
    } finally {
      setBusy(false);
    }
  };

  const applyToFolder = async () => {
    if (!result?.local_folder_path) return;
    setApplying(true);
    try {
      const applied = await api.applyLocalFolder(result.run_id);
      setAppliedInfo({written: applied.written_files.length, backupDir: applied.backup_dir});
      onNotify(
        'success',
        `Updated ${applied.written_files.length} privacy/security file(s) in place. Backup saved.`,
      );
    } catch (e) {
      onNotify('error', e instanceof Error ? e.message : 'Failed to apply upgrades to folder');
    } finally {
      setApplying(false);
    }
  };

  const copyText = (key: string, text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    onNotify('success', `Copied ${label}`);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const downloadFile = (filename: string, content: string) => {
    const blob = new Blob([content], {type: 'text/plain;charset=utf-8'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename.split('/').pop() || filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const downloadZip = async () => {
    if (!result) return;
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

  const activeFile = result?.files[activeFileIdx] ?? null;

  return (
    <section
      ref={ref}
      id="workspace"
      aria-labelledby="workspace-title"
      className="relative border-t border-white/10 bg-void px-4 py-24 sm:px-6 md:px-[6vw] md:py-32"
    >
      <div className="max-w-2xl" data-reveal>
        <p className="inline-flex items-center gap-2 font-mono text-label text-earth uppercase">
          <ShieldCheck className="size-3.5" />
          Security &amp; privacy files only
        </p>
        <h2 id="workspace-title" className="mt-3 font-display text-display text-white">
          Upload to upgrade.
        </h2>
        <p className="mt-3 text-body text-regolith/70">
          Enter or pick any project folder. Only privacy &amp; security files/folders are changed — everything else stays untouched.
        </p>
      </div>

      <div className="mt-12 grid gap-8 lg:grid-cols-12 lg:gap-10" data-reveal>
        <div className="lg:col-span-6">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
            className={`brackets flex min-h-[260px] flex-col items-center justify-center rounded-[6px] p-8 text-center transition-colors ${
              dragging ? 'bg-earth/10 text-earth' : 'bg-void-2/80 text-white/25'
            }`}
          >
            <div className="flex flex-col items-center text-regolith">
              <FolderUp className={`size-8 ${dragging ? 'text-earth' : 'text-regolith/60'}`} />
              <p className="mt-4 text-[1rem] font-medium text-white">
                {files.length
                  ? `${files.length} security file${files.length === 1 ? '' : 's'} ready`
                  : 'Drop security or privacy files'}
              </p>
              <p className="mt-1.5 max-w-sm font-mono text-[0.65rem] leading-relaxed text-dust">
                Allowed: .env · auth/middleware/policy/security/privacy code · firestore.rules · nginx.conf · SECURITY.md · OpenAPI
              </p>

              <div className="mt-6 flex flex-wrap justify-center gap-2.5">
                <button
                  type="button"
                  onClick={() => folderInputRef.current?.click()}
                  className="inline-flex items-center gap-2 rounded-[4px] bg-white px-4 py-2 font-mono text-[0.625rem] tracking-[0.14em] text-void uppercase transition-colors hover:bg-earth"
                >
                  <FolderUp className="size-3.5" />
                  Scan folder
                </button>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-2 rounded-[4px] px-4 py-2 font-mono text-[0.625rem] tracking-[0.14em] text-white uppercase ring-1 ring-white/25 transition-colors hover:bg-white hover:text-void"
                >
                  <Upload className="size-3.5" />
                  Choose file
                </button>
                <button
                  type="button"
                  onClick={loadSample}
                  className="rounded-[4px] px-3 py-2 font-mono text-[0.625rem] tracking-[0.14em] text-earth uppercase hover:text-white"
                >
                  Try sample
                </button>
              </div>

              <input
                ref={fileInputRef}
                type="file"
                multiple
                accept={ACCEPT_ATTR}
                className="hidden"
                onChange={(e) => {
                  ingestFiles(e.target.files);
                  e.target.value = '';
                }}
              />
              <input
                ref={folderInputRef}
                type="file"
                multiple
                className="hidden"
                {...({webkitdirectory: '', directory: ''} as Record<string, string>)}
                onChange={(e) => {
                  ingestFiles(e.target.files);
                  e.target.value = '';
                }}
              />
            </div>
          </div>

          {/* Local folder path input (localhost only) */}
          <div className="mt-4">
            <label className="block">
              <span className="mb-1.5 block font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase">
                Or enter your project folder path
              </span>
              <input
                type="text"
                value={folderPath}
                onChange={(e) => {
                  setFolderPath(e.target.value);
                  setAppliedInfo(null);
                  setResult(null);
                }}
                placeholder="C:\Users\you\my-project"
                className="w-full rounded-[4px] bg-void-2 px-3.5 py-2.5 font-mono text-[0.75rem] text-white ring-1 ring-white/15 outline-none placeholder:text-dust/60 focus:ring-earth"
              />
            </label>
          </div>

          {skippedNames.length > 0 && (
            <div className="mt-4 flex items-start gap-2.5 rounded-[4px] bg-sunlit/[0.06] px-3.5 py-2.5 text-[0.75rem] text-sunlit ring-1 ring-sunlit/25">
              <AlertCircle className="mt-0.5 size-3.5 shrink-0" />
              <span>
                Skipped {skippedNames.length} non-security file{skippedNames.length === 1 ? '' : 's'}:{' '}
                <span className="font-mono text-[0.6875rem] text-sunlit/85">
                  {skippedNames.slice(0, 5).join(', ')}
                  {skippedNames.length > 5 ? ` +${skippedNames.length - 5} more` : ''}
                </span>
              </span>
            </div>
          )}

          {files.length > 0 && (
            <div className="mt-4">
              <div className="mb-2 flex items-center justify-between font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase">
                <span>Accepted ({files.length})</span>
                <button
                  type="button"
                  onClick={() => {
                    setFiles([]);
                    setSkippedNames([]);
                    setResult(null);
                  }}
                  className="hover:text-white"
                >
                  Clear all
                </button>
              </div>
              <div className="max-h-40 divide-y divide-white/10 overflow-y-auto border-y border-white/10">
                {files.map((f) => (
                  <div key={f.path} className="flex items-center justify-between gap-3 py-2 text-[0.75rem]">
                    <span className="flex min-w-0 items-center gap-2 font-mono text-regolith/90">
                      <FileCode2 className="size-3.5 shrink-0 text-earth" />
                      <span className="truncate">{f.path}</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => setFiles((prev) => prev.filter((item) => item.path !== f.path))}
                      aria-label={`Remove ${f.path}`}
                      className="text-dust hover:text-white"
                    >
                      <X className="size-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="flex flex-col justify-between gap-5 rounded-[6px] bg-void-2/70 p-6 ring-1 ring-white/10 lg:col-span-6">
          <div className="space-y-4">
            <label className="block">
              <span className="mb-2 block font-mono text-label text-regolith/65 uppercase">
                Give what to do
              </span>
              <textarea
                value={goal}
                onChange={(e) => setGoal(e.target.value)}
                rows={4}
                placeholder="Example: Lock down admin routes, redact SSN & password_hash, disable wildcard CORS, and add rate limits."
                className="w-full resize-none rounded-[4px] bg-void p-4 text-[0.9375rem] leading-relaxed text-white ring-1 ring-white/15 outline-none placeholder:text-dust/70 focus:ring-earth"
              />
            </label>

            <div className="flex flex-wrap gap-2">
              {QUICK_GOALS.map((g) => (
                <button
                  key={g}
                  type="button"
                  onClick={() => setGoal(g)}
                  className={`rounded-[4px] px-3 py-1.5 font-mono text-[0.625rem] tracking-[0.12em] uppercase transition-colors ${
                    goal === g
                      ? 'bg-earth/20 text-earth ring-1 ring-earth/50'
                      : 'bg-white/[0.03] text-regolith/75 ring-1 ring-white/10 hover:text-white'
                  }`}
                >
                  {g}
                </button>
              ))}
            </div>

            {/* Engine selector: Offline / Hybrid / AI */}
            <div className="border-t border-white/10 pt-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase">
                  Engine mode · {engineMode === 'offline' ? 'instant (<0.1s)' : 'uses OpenRouter API'}
                </span>
                <div className="inline-flex rounded-[4px] bg-void p-0.5 ring-1 ring-white/15">
                  {(['offline', 'hybrid', 'ai'] as const).map((m) => (
                    <button
                      key={m}
                      type="button"
                      onClick={() => setEngineMode(m)}
                      className={`rounded-[3px] px-2.5 py-1 font-mono text-[0.625rem] tracking-[0.12em] uppercase transition-colors ${
                        engineMode === m ? 'bg-white text-void' : 'text-regolith/65 hover:text-white'
                      }`}
                    >
                      {m}
                    </button>
                  ))}
                </div>
              </div>

              {engineMode !== 'offline' && (
                <div className="space-y-2 rounded-[4px] bg-void p-3 ring-1 ring-white/10 text-[0.75rem]">
                  {aiStatus.configured && (
                    <p className="text-regolith/75">
                      Server AI configured: {aiStatus.provider} ({aiStatus.model}).
                    </p>
                  )}
                  <label className="flex items-start gap-2.5 cursor-pointer text-regolith/85">
                    <input
                      type="checkbox"
                      checked={aiConsent}
                      onChange={(e) => setAiConsent(e.target.checked)}
                      className="mt-0.5 accent-earth"
                    />
                    <span>
                      I agree to send the selected security/privacy files to the configured server AI API for upgrading.
                    </span>
                  </label>
                </div>
              )}
            </div>
          </div>

          <button
            type="button"
            disabled={busy || (!files.length && !folderPath.trim()) || (engineMode !== 'offline' && !aiConsent)}
            onClick={runUpgrade}
            className="inline-flex w-full items-center justify-center gap-2.5 rounded-[4px] bg-earth px-6 py-4 font-mono text-label text-void uppercase transition-colors hover:bg-white disabled:opacity-40"
          >
            {busy ? <Loader2 className="size-4 animate-spin" /> : <Sparkles className="size-4" />}
            {busy ? 'Running…' : 'Run upgrade'}
          </button>
        </div>
      </div>

      {result && (
        <div className="mt-14 space-y-6 border-t border-white/10 pt-10">
          <div className="flex flex-col gap-5 sm:flex-row sm:items-end sm:justify-between">
            <div>
              <p className="font-mono text-label text-earth uppercase">
                Check output
                {result.ai_status?.used
                  ? ` · ${result.engine_mode} (${result.ai_status.provider})`
                  : ''}
              </p>
              <h3 className="mt-2 font-display text-[clamp(1.25rem,2.4vw,1.9rem)] tracking-[0.06em] text-white">
                {result.project_name}
              </h3>
              {(result.untouched_count ?? 0) > 0 && (
                <p className="mt-1 font-mono text-[0.6875rem] text-dust">
                  {result.files_scanned} privacy/security file(s) inspected · {result.untouched_count} other file(s) untouched
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              {result.local_folder_path && result.files_changed > 0 && (
                <button
                  type="button"
                  disabled={applying}
                  onClick={applyToFolder}
                  className="inline-flex items-center gap-2 rounded-[4px] bg-earth px-5 py-3 font-mono text-label text-void uppercase transition-colors hover:bg-white disabled:opacity-50"
                >
                  {applying ? <Loader2 className="size-3.5 animate-spin" /> : <ShieldCheck className="size-3.5" />}
                  {appliedInfo ? `Applied (${appliedInfo.written})` : 'Apply to folder'}
                </button>
              )}
              <button
                type="button"
                onClick={() => document.getElementById('demo')?.scrollIntoView({behavior: 'smooth', block: 'start'})}
                className="inline-flex items-center gap-2 rounded-[4px] px-4 py-3 font-mono text-label text-earth uppercase ring-1 ring-earth/45 transition-colors hover:bg-earth hover:text-void"
              >
                <ShieldCheck className="size-3.5" />
                View test report ↓
              </button>
              <button
                type="button"
                onClick={downloadZip}
                className="inline-flex items-center gap-2 rounded-[4px] bg-white px-5 py-3 font-mono text-label text-void uppercase transition-colors hover:bg-earth"
              >
                <Download className="size-3.5" />
                Download ZIP
              </button>
            </div>
          </div>

          {appliedInfo && (
            <div className="rounded-[4px] bg-earth/10 px-4 py-3 font-mono text-[0.75rem] text-earth ring-1 ring-earth/30">
              Updated {appliedInfo.written} privacy/security file(s) only. All other files remained untouched.
              {appliedInfo.backupDir ? ` Backup: ${appliedInfo.backupDir}` : ''}
            </div>
          )}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 sm:gap-4">
            {[
              {
                label: 'Score',
                value: `${result.before_score}→${result.after_score}%`,
                sub:
                  result.after_score > result.before_score
                    ? `+${result.after_score - result.before_score}% verified`
                    : `${result.files_scanned} scanned`,
                cls: 'text-earth',
              },
              {
                label: 'Issues',
                value: `${result.issues_found}→${result.remaining_issues}`,
                sub: `${Math.max(0, result.issues_found - result.remaining_issues)} auto-fixed`,
                cls: result.remaining_issues > 0 ? 'text-sunlit' : 'text-earth',
              },
              {
                label: 'Upgraded',
                value: `${result.files_changed}/${result.files_scanned}`,
                sub: result.proof?.guard_attached ? 'guard wired' : 'files changed',
                cls: 'text-white',
              },
              {
                label: 'Syntax',
                value:
                  result.proof && result.proof.syntax_checked > 0
                    ? `${result.proof.syntax_passed}/${result.proof.syntax_checked}`
                    : `${result.rules_compiled}`,
                sub:
                  result.proof && result.proof.syntax_checked > 0
                    ? result.proof.syntax_failed === 0
                      ? 'AST/JSON valid'
                      : `${result.proof.syntax_failed} skipped`
                    : 'rules compiled',
                cls: result.proof && result.proof.syntax_failed > 0 ? 'text-rose-300' : 'text-earth',
              },
            ].map((stat) => (
              <div key={stat.label} className="brackets bg-void-2 px-4 py-4 text-center text-white/20">
                <p className={`font-display text-[1.4rem] leading-none tabular-nums sm:text-[1.85rem] ${stat.cls}`}>
                  {stat.value}
                </p>
                <p className="mt-2 font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase">{stat.label}</p>
                <p className="mt-1 font-mono text-[0.6rem] text-regolith/60">{stat.sub}</p>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1 rounded-[4px] bg-void-2 p-1 ring-1 ring-white/10 w-fit">
            {[
              {id: 'summary', label: 'Summary'},
              {id: 'diff', label: 'Diff'},
              {id: 'files', label: 'Upgraded files'},
              {id: 'policy', label: 'Policy & tests'},
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id as 'summary' | 'diff' | 'files' | 'policy')}
                className={`rounded-[3px] px-3.5 py-2 font-mono text-[0.625rem] tracking-[0.14em] uppercase transition-colors ${
                  tab === t.id ? 'bg-white text-void' : 'text-regolith/65 hover:text-white'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {tab === 'summary' && (
            <div className="space-y-6">
              {result.proof && (
                <div className="rounded-[4px] bg-void-2/80 p-4 ring-1 ring-earth/30">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="inline-flex items-center gap-2 font-mono text-[0.625rem] tracking-[0.14em] text-earth uppercase">
                      <ShieldCheck className="size-3.5" />
                      Upgrade guarantee · Proof {result.proof.sha256_proof}
                    </p>
                    <button
                      type="button"
                      onClick={() => copyText('proof', result.proof!.sha256_proof, 'SHA-256 Proof ID')}
                      className="inline-flex items-center gap-1 font-mono text-[0.6rem] tracking-[0.12em] text-regolith/75 uppercase hover:text-white"
                    >
                      {copiedKey === 'proof' ? <Check className="size-3 text-earth" /> : <Copy className="size-3" />}
                      {copiedKey === 'proof' ? 'Copied' : 'Copy ID'}
                    </button>
                  </div>
                  <div className="mt-3 flex flex-wrap gap-2 font-mono text-[0.625rem] text-regolith/85">
                    <span className="rounded-[3px] bg-earth/12 px-2.5 py-1 text-earth">
                      {result.proof.prompt_clauses} English rule(s) → {result.proof.probes_generated} test probe(s)
                    </span>
                    <span className="rounded-[3px] bg-white/[0.04] px-2.5 py-1 ring-1 ring-white/10">
                      {result.proof.syntax_checked > 0
                        ? `${result.proof.syntax_passed}/${result.proof.syntax_checked} syntax verified (invalid AI auto-rejected)`
                        : 'Syntax verified'}
                    </span>
                    {result.proof.guard_attached && (
                      <span className="rounded-[3px] bg-white/[0.04] px-2.5 py-1 ring-1 ring-white/10">
                        intentlock_guard.py wired with prompt limits
                      </span>
                    )}
                    <span className="rounded-[3px] bg-white/[0.04] px-2.5 py-1 ring-1 ring-white/10">
                      Non-security files untouched · backup on apply
                    </span>
                  </div>
                </div>
              )}
              {result.ai_summary && (
                <div className="rounded-[4px] bg-void-2 p-4 ring-1 ring-earth/30 text-[0.875rem] text-white/90">
                  <p className="mb-1 font-mono text-[0.625rem] tracking-[0.14em] text-earth uppercase">AI summary</p>
                  <p>{result.ai_summary}</p>
                </div>
              )}
              {result.ai_status?.fallback_reason && (
                <p className="rounded-[4px] bg-sunlit/[0.06] px-3.5 py-2.5 text-[0.75rem] text-sunlit ring-1 ring-sunlit/25">
                  {result.ai_status.fallback_reason}
                </p>
              )}
              {result.proof && result.proof.rules_trace.length > 0 && (
                <div>
                  <p className="mb-3 font-mono text-label text-earth uppercase">
                    Your English prompt → enforced rules ({result.proof.rules_trace.length})
                  </p>
                  <div className="divide-y divide-white/10 border-y border-white/10">
                    {result.proof.rules_trace.map((r) => (
                      <div key={r.id} className="py-3 text-[0.8125rem]">
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0">
                            <p className="text-white">{r.title}</p>
                            <p className="mt-0.5 font-mono text-[0.65rem] text-dust">
                              “{r.intent_text}”
                            </p>
                          </div>
                          <span className="shrink-0 rounded-[3px] bg-white/[0.04] px-2 py-0.5 font-mono text-[0.6rem] text-regolith/75 ring-1 ring-white/10">
                            {r.owasp_ref.split(' ')[0]} · {r.probe_count} probe{r.probe_count === 1 ? '' : 's'}
                          </span>
                        </div>
                        {r.params.length > 0 && (
                          <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[0.6rem] text-earth">
                            {r.params.map((p) => (
                              <span key={p} className="rounded-[3px] bg-earth/10 px-2 py-0.5">
                                {p}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {result.warnings && result.warnings.length > 0 && (
                <div className="rounded-[4px] bg-sunlit/[0.06] px-3.5 py-2.5 text-[0.75rem] text-sunlit ring-1 ring-sunlit/25 space-y-1">
                  {result.warnings.map((w, i) => (
                    <p key={i}>{w}</p>
                  ))}
                </div>
              )}
              {result.files.some((f) => f.changed) && (
                <div>
                  <p className="mb-3 font-mono text-label text-earth uppercase">Upgrades applied</p>
                  <div className="divide-y divide-white/10 border-y border-white/10">
                    {result.files
                      .filter((f) => f.changed)
                      .map((f) => (
                        <div key={f.path} className="py-3.5 text-[0.875rem]">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <p className="font-mono text-[0.8125rem] text-white">{f.path}</p>
                            <span className="rounded-[3px] bg-earth/10 px-2 py-0.5 font-mono text-[0.6rem] text-earth uppercase">
                              {f.syntax_status}
                            </span>
                          </div>
                          <p className="mt-1 text-dust">{f.changes.join(' · ')}</p>
                        </div>
                      ))}
                  </div>
                </div>
              )}

              <div>
                <p className="mb-3 font-mono text-label text-regolith/70 uppercase">
                  Issues found ({result.issues.length})
                </p>
                {result.issues.length === 0 ? (
                  <p className="border-y border-white/10 py-6 font-mono text-[0.75rem] text-earth uppercase">
                    No issues flagged — looking clean.
                  </p>
                ) : (
                  <div className="max-h-80 divide-y divide-white/10 overflow-y-auto border-y border-white/10">
                    {result.issues.map((iss, i) => (
                      <div key={i} className="flex flex-col gap-1.5 py-3.5 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
                        <div className="min-w-0">
                          <p className="text-[0.875rem] text-white">{iss.title}</p>
                          <p className="mt-0.5 font-mono text-[0.6875rem] text-dust">
                            {iss.file_path}:{iss.line} · {iss.fix}
                          </p>
                        </div>
                        <SeverityBadge severity={iss.severity} />
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'diff' && (
            <div className="rounded-[6px] bg-void-2 p-5 ring-1 ring-white/10">
              <div className="mb-3 flex items-center justify-between">
                <span className="font-mono text-[0.75rem] text-earth">changes.diff</span>
                {result.combined_diff && (
                  <button
                    type="button"
                    onClick={() => copyText('diff', result.combined_diff, 'changes.diff')}
                    className="inline-flex items-center gap-1.5 font-mono text-[0.625rem] tracking-[0.14em] text-white uppercase hover:text-earth"
                  >
                    {copiedKey === 'diff' ? <Check className="size-3 text-earth" /> : <Copy className="size-3" />}
                    {copiedKey === 'diff' ? 'Copied' : 'Copy diff'}
                  </button>
                )}
              </div>
              {result.combined_diff ? (
                <pre className="max-h-[460px] overflow-auto rounded-[4px] bg-void p-4 font-mono text-[0.6875rem] leading-5 ring-1 ring-white/10">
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
              ) : (
                <p className="py-10 text-center font-mono text-[0.75rem] text-dust uppercase">
                  No automatic line edits needed — check Policy &amp; Tests or Summary.
                </p>
              )}
            </div>
          )}

          {tab === 'files' && (
            <div className="grid gap-5 lg:grid-cols-12">
              <div className="space-y-1.5 lg:col-span-4">
                {result.files.map((f, idx) => (
                  <button
                    key={f.path}
                    type="button"
                    onClick={() => setActiveFileIdx(idx)}
                    className={`flex w-full items-center justify-between gap-2 rounded-[4px] px-3.5 py-2.5 text-left font-mono text-[0.75rem] ring-1 transition-colors ${
                      idx === activeFileIdx
                        ? 'bg-void-2 text-white ring-earth/55'
                        : 'bg-void-2/40 text-regolith/70 ring-white/10 hover:text-white'
                    }`}
                  >
                    <span className="truncate">{f.path}</span>
                    {f.changed && <span className="shrink-0 text-[0.6rem] text-earth uppercase">Updated</span>}
                  </button>
                ))}
              </div>
              <div className="rounded-[6px] bg-void-2 p-5 ring-1 ring-white/10 lg:col-span-8">
                {activeFile && (
                  <>
                    <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[0.75rem] text-earth">{activeFile.path}</span>
                        <span className="rounded-[3px] bg-earth/10 px-2 py-0.5 font-mono text-[0.6rem] text-earth uppercase">
                          {activeFile.syntax_status}
                        </span>
                      </div>
                      <div className="flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => copyText(activeFile.path, activeFile.upgraded, activeFile.path)}
                          className="inline-flex items-center gap-1 font-mono text-[0.625rem] tracking-[0.14em] text-white uppercase hover:text-earth"
                        >
                          {copiedKey === activeFile.path ? <Check className="size-3 text-earth" /> : <Copy className="size-3" />}
                          Copy
                        </button>
                        <button
                          type="button"
                          onClick={() => downloadFile(activeFile.path, activeFile.upgraded)}
                          className="inline-flex items-center gap-1 font-mono text-[0.625rem] tracking-[0.14em] text-earth uppercase hover:text-white"
                        >
                          <Download className="size-3" />
                          Save
                        </button>
                      </div>
                    </div>
                    <pre className="max-h-[440px] overflow-auto rounded-[4px] bg-void p-4 font-mono text-[0.6875rem] leading-5 text-regolith/90 ring-1 ring-white/10">
                      {activeFile.upgraded}
                    </pre>
                  </>
                )}
              </div>
            </div>
          )}

          {tab === 'policy' && (
            <div className="grid gap-5 lg:grid-cols-2">
              <div className="rounded-[6px] bg-void-2 p-5 ring-1 ring-white/10">
                <div className="mb-3 flex items-center justify-between">
                  <span className="font-mono text-[0.75rem] text-earth">intentlock.policy.yaml</span>
                  <button
                    type="button"
                    onClick={() => copyText('yaml', result.policy_yaml, 'intentlock.policy.yaml')}
                    className="inline-flex items-center gap-1 font-mono text-[0.625rem] tracking-[0.14em] text-white uppercase hover:text-earth"
                  >
                    {copiedKey === 'yaml' ? <Check className="size-3 text-earth" /> : <Copy className="size-3" />}
                    Copy
                  </button>
                </div>
                <pre className="max-h-96 overflow-auto rounded-[4px] bg-void p-4 font-mono text-[0.6875rem] leading-5 text-earth/90 ring-1 ring-white/10">
                  {result.policy_yaml}
                </pre>
              </div>

              <div className="rounded-[6px] bg-void-2 p-5 ring-1 ring-white/10">
                <div className="mb-3 flex items-center justify-between">
                  <span className="font-mono text-[0.75rem] text-earth">test_intentlock_generated.py</span>
                  <button
                    type="button"
                    onClick={() => copyText('pytest', result.pytest_suite, 'pytest suite')}
                    className="inline-flex items-center gap-1 font-mono text-[0.625rem] tracking-[0.14em] text-white uppercase hover:text-earth"
                  >
                    {copiedKey === 'pytest' ? <Check className="size-3 text-earth" /> : <Copy className="size-3" />}
                    Copy
                  </button>
                </div>
                <pre className="max-h-96 overflow-auto rounded-[4px] bg-void p-4 font-mono text-[0.6875rem] leading-5 text-regolith/85 ring-1 ring-white/10">
                  {result.pytest_suite}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
