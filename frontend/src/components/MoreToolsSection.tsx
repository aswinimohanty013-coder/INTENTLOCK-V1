import {useState} from 'react';
import {Check, ChevronDown, ChevronUp, Code2, Copy, Download, ExternalLink, FileSearch, Loader2, Play} from 'lucide-react';
import {api} from '../api';
import {useReveals} from '../hooks/useReveals';
import type {IntentPreset, PolicyDocument, PolicyRule, VerificationRun} from '../types';
import {CodeAuditView} from './CodeAuditView';
import {ExportsView} from './ExportsView';

/**
 * Advanced tools tucked cleanly behind one toggle so first-time users see a
 * calm, uncluttered page while power users still have full control.
 */
export function MoreToolsSection({
  policy,
  policyYaml,
  presets,
  latestRun,
  busy,
  onCompile,
  onToggleRule,
  onUpdateRule,
  onNotify,
}: {
  policy: PolicyDocument;
  policyYaml: string;
  presets: IntentPreset[];
  latestRun: VerificationRun | null;
  busy: boolean;
  onCompile: (payload: {name: string; intent_text: string; description?: string}) => Promise<void>;
  onToggleRule: (ruleId: string, enabled: boolean) => Promise<void>;
  onUpdateRule: (ruleId: string, patch: {conditions?: PolicyRule['conditions']}) => Promise<void>;
  onNotify: (type: 'success' | 'error', msg: string) => void;
}) {
  const ref = useReveals<HTMLElement>();
  const [open, setOpen] = useState(false);
  const [sub, setSub] = useState<'rules' | 'yaml' | 'ast' | 'exports' | 'external'>('rules');
  const [intentText, setIntentText] = useState(policy.intent_text);
  const [copied, setCopied] = useState(false);
  const [extUrl, setExtUrl] = useState('');
  const [extBusy, setExtBusy] = useState(false);
  const [extRun, setExtRun] = useState<VerificationRun | null>(null);

  const runExternal = async () => {
    if (!extUrl.trim()) return;
    setExtBusy(true);
    try {
      const res = await api.verify({target_url: extUrl.trim()});
      setExtRun(res.run);
      onNotify('success', `Scanned ${extUrl.trim()}: ${res.run.score}%.`);
    } catch (e) {
      onNotify('error', e instanceof Error ? e.message : 'External scan failed');
    } finally {
      setExtBusy(false);
    }
  };

  return (
    <section
      ref={ref}
      id="more"
      aria-label="More tools"
      className="relative z-10 border-t border-white/10 bg-void px-4 py-16 sm:px-6 md:px-[6vw]"
    >
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between" data-reveal>
        <div>
          <p className="font-mono text-label text-dust uppercase">Advanced</p>
          <p className="mt-1 text-[0.9375rem] text-regolith/80">
            Edit policy rules, inspect YAML, run AST route scans, or export CI files.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          className="inline-flex w-fit items-center gap-2 rounded-[4px] bg-void-2 px-5 py-2.5 font-mono text-label text-white uppercase ring-1 ring-white/20 hover:bg-white hover:text-void"
        >
          {open ? 'Hide tools' : 'Open tools'}
          {open ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
        </button>
      </div>

      {open && (
        <div className="mt-10 space-y-6 border-t border-white/10 pt-8">
          <div className="flex flex-wrap gap-1 rounded-[4px] bg-void-2 p-1 ring-1 ring-white/10 w-fit">
            {[
              {id: 'rules', label: 'Rules'},
              {id: 'yaml', label: 'YAML', icon: <Code2 className="size-3.5" />},
              {id: 'ast', label: 'AST scan', icon: <FileSearch className="size-3.5" />},
              {id: 'exports', label: 'Exports', icon: <Download className="size-3.5" />},
              {id: 'external', label: 'External URL', icon: <ExternalLink className="size-3.5" />},
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setSub(t.id as typeof sub)}
                className={`inline-flex items-center gap-1.5 rounded-[3px] px-3 py-1.5 font-mono text-[0.625rem] tracking-[0.14em] uppercase transition-colors ${
                  sub === t.id ? 'bg-white text-void' : 'text-regolith/65 hover:text-white'
                }`}
              >
                {t.icon}
                {t.label}
              </button>
            ))}
          </div>

          {sub === 'rules' && (
            <div className="grid gap-8 lg:grid-cols-2">
              <div className="space-y-4">
                <div className="flex flex-wrap gap-2">
                  {presets.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      disabled={busy}
                      onClick={() => {
                        setIntentText(p.intent_text);
                        onCompile({name: p.name, intent_text: p.intent_text, description: p.description});
                      }}
                      className="rounded-[4px] px-3 py-1 font-mono text-[0.625rem] text-regolith/80 uppercase ring-1 ring-white/15 hover:text-white"
                    >
                      {p.name.replace('NovaPay ', '').replace(' Suite', '').replace(' Baseline', '')}
                    </button>
                  ))}
                </div>
                <textarea
                  value={intentText}
                  onChange={(e) => setIntentText(e.target.value)}
                  rows={9}
                  className="w-full rounded-[4px] bg-void-2 p-4 text-[0.875rem] leading-relaxed text-white ring-1 ring-white/15 outline-none focus:ring-earth"
                />
                <button
                  type="button"
                  disabled={busy || !intentText.trim()}
                  onClick={() => onCompile({name: policy.name, intent_text: intentText})}
                  className="inline-flex items-center gap-2 rounded-[4px] bg-white px-5 py-2.5 font-mono text-label text-void uppercase hover:bg-earth disabled:opacity-50"
                >
                  {busy ? <Loader2 className="size-3.5 animate-spin" /> : <Check className="size-3.5" />}
                  Save rules
                </button>
              </div>

              <div className="max-h-96 divide-y divide-white/10 overflow-y-auto border-y border-white/10 pr-2">
                {policy.rules.map((r) => (
                  <div key={r.id} className="py-3">
                    <div className="flex items-center justify-between gap-3">
                      <span className={`text-[0.875rem] ${r.enabled ? 'text-white' : 'text-dust line-through'}`}>
                        {r.title}
                      </span>
                      <button
                        type="button"
                        onClick={() => onToggleRule(r.id, !r.enabled)}
                        className="rounded-[3px] px-2 py-0.5 font-mono text-[0.625rem] uppercase ring-1 ring-white/20 text-earth"
                      >
                        {r.enabled ? 'On' : 'Off'}
                      </button>
                    </div>
                    {r.enabled && r.category === 'numeric_limit' && (
                      <div className="mt-2 flex items-center gap-2 font-mono text-[0.6875rem] text-dust">
                        Limit:
                        <input
                          type="number"
                          min={100}
                          step={500}
                          defaultValue={r.conditions.max_amount ?? 10000}
                          onBlur={(e) => {
                            const val = Number(e.target.value);
                            if (val > 0) onUpdateRule(r.id, {conditions: {...r.conditions, max_amount: val}});
                          }}
                          className="w-24 rounded-[3px] bg-void-2 px-2 py-0.5 text-white ring-1 ring-white/15"
                        />
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {sub === 'yaml' && (
            <div className="rounded-[6px] bg-void-2 p-5 ring-1 ring-white/10">
              <div className="mb-3 flex justify-between">
                <span className="font-mono text-[0.75rem] text-earth">intentlock.policy.yaml</span>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(policyYaml);
                    setCopied(true);
                    onNotify('success', 'Copied YAML');
                    setTimeout(() => setCopied(false), 1500);
                  }}
                  className="inline-flex items-center gap-1 font-mono text-[0.625rem] text-white uppercase hover:text-earth"
                >
                  {copied ? <Check className="size-3 text-earth" /> : <Copy className="size-3" />}
                  Copy
                </button>
              </div>
              <pre className="max-h-96 overflow-auto rounded-[4px] bg-void p-4 font-mono text-[0.6875rem] leading-5 text-earth/90">
                {policyYaml}
              </pre>
            </div>
          )}

          {sub === 'ast' && <CodeAuditView onNotify={onNotify} />}
          {sub === 'exports' && <ExportsView refreshKey={`${policy.updated_at}-${latestRun?.run_id ?? 'none'}`} onNotify={onNotify} />}

          {sub === 'external' && (
            <div className="space-y-4 rounded-[6px] bg-void-2 p-5 ring-1 ring-white/10">
              <div className="flex flex-col gap-3 sm:flex-row">
                <input
                  value={extUrl}
                  onChange={(e) => setExtUrl(e.target.value)}
                  placeholder="http://localhost:9000"
                  className="flex-1 rounded-[4px] bg-void px-4 py-2.5 font-mono text-[0.8125rem] text-white ring-1 ring-white/15 outline-none focus:ring-earth"
                />
                <button
                  type="button"
                  disabled={extBusy || !extUrl.trim()}
                  onClick={runExternal}
                  className="inline-flex items-center justify-center gap-2 rounded-[4px] bg-white px-5 py-2.5 font-mono text-label text-void uppercase hover:bg-earth disabled:opacity-50"
                >
                  {extBusy ? <Loader2 className="size-3.5 animate-spin" /> : <Play className="size-3.5 fill-current" />}
                  Run
                </button>
              </div>
              {extRun && (
                <p className="font-mono text-[0.75rem] text-earth">
                  {extRun.target_label}: {extRun.score}% ({extRun.passed}/{extRun.total_probes} passed)
                </p>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
