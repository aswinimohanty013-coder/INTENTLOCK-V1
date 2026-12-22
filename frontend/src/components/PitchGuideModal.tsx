import {useState} from 'react';
import {Check, Copy, X} from 'lucide-react';

const PITCH_SCRIPT =
  'Most security scanners only catch syntax typos—not broken business rules like refund caps, cross-company leaks, or missing login limits. With IntentLock, you upload a project folder, type what you want in plain English, and hit Run upgrade. In under a tenth of a second offline, it compiles your English rules into typed Policy IR, hardens only security and privacy files with AST/JSON syntax checks and a SHA-256 Proof ID, and immediately directs your project into isolated live testing below—showing weakness before vs. after and blocking real attacks in under 1 millisecond with zero false positives.';

const HOW_TO_USE = [
  {
    step: '01',
    title: 'Upload files, pick a folder, or try sample',
    detail: 'Use Scan folder, Choose file, paste a local folder path, or click Try sample in Upload to upgrade. Only security & privacy files are read; app code like UI/assets stays untouched.',
  },
  {
    step: '02',
    title: 'Describe rules in plain English',
    detail: 'Type one or more comma-separated rules—or click a quick chip like "Limit login to 3 tries/min, cap refunds at 5000, hide email & ssn, block wildcard CORS".',
  },
  {
    step: '03',
    title: 'Choose engine mode',
    detail: 'Stay on Offline (<0.1s, zero API cost, works without Wi-Fi) for instant deterministic upgrades, or switch to Hybrid / AI (OpenRouter openrouter/free) with consent for extra AI rewrites.',
  },
  {
    step: '04',
    title: 'Click Run upgrade → auto-jumps to live report',
    detail: 'The page scrolls straight down to Test it live for your uploaded project: inspect weakness % before vs. after, severity breakdown, file-by-file changes, exact code diff, Prompt → Rules trace, and SHA-256 Proof ID.',
  },
  {
    step: '05',
    title: 'Test OFF / Watch / ON on your project',
    detail: 'Switch modes and click the generated attack & safe-user buttons (admin check, cross-company read, SSRF probe, refund/export caps, login burst, PII redaction). Every check runs on an isolated mirror of your routes—never executing untrusted code.',
  },
  {
    step: '06',
    title: 'Apply safely or export for CI',
    detail: 'Click Apply to folder (creates a .intentlock-backup copy first) or download ZIP. Open Advanced → Open tools for Policy YAML, AST route scan, pytest suite, GitHub Action, or an external staging URL.',
  },
];

const METRICS = [
  {label: 'Sample upgrade', value: '37% → 100%', note: '63% → 0% weakness · 17 → 0 issues'},
  {label: 'Uploaded live test', value: '14% → 100%', note: 'OFF (1/7) vs ON (7/7) · <0.05 ms eval'},
  {label: 'Offline speed', value: '44 ms', note: '11.8 ms folder scan (skips node_modules)'},
  {label: 'Built-in Sample API', value: '31% → 100%', note: '22/22 probes · 0 false positives · 7× burst'},
];

const QA_ITEMS = [
  {
    q: 'Is this just an LLM wrapper?',
    a: 'No. The core compiler, AST scanner, guard generator, and live verifier are 100% deterministic and offline (22/22 edge tests). OpenRouter AI is optional and strictly syntax-checked.',
  },
  {
    q: 'How do you guarantee it won’t break my code?',
    a: 'Every Python/JSON edit is verified with ast.parse / json.loads (invalid AI edits auto-rollback to the safe local version), non-security files are never touched, and Apply to folder writes a backup inside .intentlock-backup/.',
  },
  {
    q: 'What is the runtime latency?',
    a: 'Sub-millisecond (0.007–0.05 ms in our isolated checks), because requests are checked against typed in-memory Policy IR—never an external LLM call.',
  },
  {
    q: 'Does live testing execute my uploaded code?',
    a: 'No. IntentLock safely inspects your routes via Python AST and mounts an isolated FastAPI mirror wrapped in IntentLockMiddleware to verify OFF / Watch / ON behavior without running arbitrary code.',
  },
];

export function PitchGuideModal({open, onClose}: {open: boolean; onClose: () => void}) {
  const [copied, setCopied] = useState(false);
  const [tab, setTab] = useState<'pitch' | 'guide' | 'qa'>('pitch');

  if (!open) return null;

  const copyScript = () => {
    navigator.clipboard.writeText(PITCH_SCRIPT);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-void/80 p-4 backdrop-blur-md"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-labelledby="pitch-modal-title"
    >
      <div
        className="brackets max-h-[88vh] w-full max-w-2xl space-y-6 overflow-y-auto bg-void-2 p-7 text-white/25 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="space-y-5 text-regolith">
          <div className="flex items-start justify-between gap-3">
            <div>
              <p className="font-mono text-label text-earth uppercase">Presenter sheet &amp; guide</p>
              <h2 id="pitch-modal-title" className="mt-2 font-display text-[1.25rem] tracking-[0.06em] text-white">
                Pitch &amp; use IntentLock.
              </h2>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close pitch guide"
              className="rounded-[4px] p-1.5 text-dust hover:text-white"
            >
              <X className="size-4" />
            </button>
          </div>

          <div className="inline-flex rounded-[4px] bg-void p-1 ring-1 ring-white/10">
            {[
              {id: 'pitch', label: 'Pitch & proof'},
              {id: 'guide', label: 'How to use'},
              {id: 'qa', label: 'Judge Q&A'},
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id as 'pitch' | 'guide' | 'qa')}
                className={`rounded-[3px] px-3.5 py-1.5 font-mono text-[0.625rem] tracking-[0.14em] uppercase transition-colors ${
                  tab === t.id ? 'bg-white text-void' : 'text-regolith/70 hover:text-white'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {tab === 'pitch' && (
            <div className="space-y-5">
              <div className="rounded-[6px] bg-void p-5 ring-1 ring-earth/30">
                <div className="mb-3 flex items-center justify-between">
                  <span className="font-mono text-[0.625rem] tracking-[0.14em] text-earth uppercase">45-second script</span>
                  <button
                    type="button"
                    onClick={copyScript}
                    className="inline-flex items-center gap-1.5 font-mono text-[0.625rem] tracking-[0.14em] text-regolith/75 uppercase hover:text-white"
                  >
                    {copied ? <Check className="size-3 text-earth" /> : <Copy className="size-3" />}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <p className="text-[0.875rem] leading-relaxed text-white/90">“{PITCH_SCRIPT}”</p>
              </div>

              <div className="grid grid-cols-2 gap-3">
                {METRICS.map((m) => (
                  <div key={m.label} className="rounded-[4px] bg-void p-3.5 ring-1 ring-white/10">
                    <p className="font-mono text-[0.6rem] tracking-[0.12em] text-dust uppercase">{m.label}</p>
                    <p className="mt-1 font-display text-[1.2rem] text-earth">{m.value}</p>
                    <p className="mt-0.5 text-[0.75rem] text-regolith/75">{m.note}</p>
                  </div>
                ))}
              </div>

              <div className="space-y-2.5 text-[0.8125rem]">
                <p className="font-mono text-label text-white uppercase">Live demo sequence</p>
                <ol className="space-y-2 text-regolith/80">
                  <li><span className="font-mono text-earth">01</span> In <strong>Upload to upgrade</strong>, click <strong>Try sample</strong> (or enter a real folder path).</li>
                  <li><span className="font-mono text-earth">02</span> Pick the 4-rule English chip and click <strong>Run upgrade</strong> (completes in &lt;0.1s offline).</li>
                  <li><span className="font-mono text-earth">03</span> Point at the auto-opened report: weakness <strong>63% → 0%</strong>, <strong>Prompt → Rules</strong>, <strong>SHA-256 Proof ID</strong>, and <strong>AST valid</strong> diff.</li>
                  <li><span className="font-mono text-earth">04</span> Toggle <strong>OFF → Watch → ON</strong> in <strong>Test it live</strong> for that project and trigger the login burst &amp; admin check.</li>
                  <li><span className="font-mono text-earth">05</span> Click <strong>Apply to folder</strong> (backup created) or <strong>ZIP</strong>, then show <strong>Advanced → Exports</strong> for pytest &amp; GitHub Actions.</li>
                </ol>
              </div>
            </div>
          )}

          {tab === 'guide' && (
            <div className="space-y-3">
              {HOW_TO_USE.map((item) => (
                <div key={item.step} className="flex gap-3.5 rounded-[4px] bg-void p-4 ring-1 ring-white/10">
                  <span className="shrink-0 font-mono text-[0.75rem] text-earth">{item.step}</span>
                  <div>
                    <p className="text-[0.875rem] font-medium text-white">{item.title}</p>
                    <p className="mt-1 text-[0.8125rem] leading-relaxed text-regolith/75">{item.detail}</p>
                  </div>
                </div>
              ))}
              <p className="rounded-[4px] bg-white/[0.03] px-3.5 py-2.5 font-mono text-[0.6875rem] text-dust ring-1 ring-white/10">
                CLI verification: <span className="text-earth">python backend\tests\test_intentlock_core.py</span> (22/22 compiler suite, 31%→100% sample API, burst test, and export checks).
              </p>
            </div>
          )}

          {tab === 'qa' && (
            <div className="space-y-3">
              {QA_ITEMS.map((item) => (
                <div key={item.q} className="rounded-[4px] bg-void p-4 ring-1 ring-white/10">
                  <p className="text-[0.875rem] font-medium text-white">“{item.q}”</p>
                  <p className="mt-1.5 text-[0.8125rem] leading-relaxed text-regolith/80">{item.a}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
