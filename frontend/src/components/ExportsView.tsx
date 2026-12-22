import {useEffect, useState, type ReactNode} from 'react';
import {Check, Copy, Download, FileCode, GitCompare, Loader2, ShieldCheck, Workflow} from 'lucide-react';
import {api} from '../api';
import type {ExportArtifact} from '../types';

const EXPORT_META: Record<string, {label: string; desc: string; icon: ReactNode}> = {
  policy_yaml: {label: 'Policy YAML', desc: 'Declarative policy spec', icon: <ShieldCheck className="size-3.5" />},
  policy_json: {label: 'Policy JSON IR', desc: 'Typed intermediate model', icon: <FileCode className="size-3.5" />},
  pytest_suite: {label: 'Pytest Suite', desc: 'Automated regression tests', icon: <FileCode className="size-3.5" />},
  patch_diff: {label: 'Guard Patch Diff', desc: 'Drop-in FastAPI diff', icon: <GitCompare className="size-3.5" />},
  github_action: {label: 'GitHub Action CI', desc: 'Fail PRs on policy drift', icon: <Workflow className="size-3.5" />},
  audit_report: {label: 'Proof Report (.md)', desc: 'Before/After summary', icon: <ShieldCheck className="size-3.5" />},
};

export function ExportsView({
  refreshKey,
  onNotify,
}: {
  refreshKey: string;
  onNotify: (type: 'success' | 'error', msg: string) => void;
}) {
  const [exportsMap, setExportsMap] = useState<Record<string, ExportArtifact> | null>(null);
  const [activeKey, setActiveKey] = useState('policy_yaml');
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setLoading(true);
    api
      .getExports()
      .then((res) => setExportsMap(res.exports))
      .catch((e) => onNotify('error', e instanceof Error ? e.message : 'Failed to load exports'))
      .finally(() => setLoading(false));
  }, [refreshKey]);

  const current = exportsMap?.[activeKey];

  const handleCopy = () => {
    if (!current) return;
    navigator.clipboard.writeText(current.content);
    setCopied(true);
    onNotify('success', `Copied ${current.filename}`);
    setTimeout(() => setCopied(false), 1600);
  };

  const handleDownload = () => {
    if (!current) return;
    const blob = new Blob([current.content], {type: 'text/plain;charset=utf-8'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = current.filename.split('/').pop() || current.filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const renderCode = (artifact: ExportArtifact) => {
    if (artifact.language === 'diff') {
      return (
        <pre className="max-h-[540px] overflow-auto rounded-[4px] bg-void p-4 font-mono text-[0.6875rem] leading-5 ring-1 ring-white/10">
          {artifact.content.split('\n').map((line, i) => {
            const cls =
              line.startsWith('+') && !line.startsWith('+++')
                ? 'bg-earth/12 text-earth'
                : line.startsWith('-') && !line.startsWith('---')
                ? 'bg-rose-300/12 text-rose-300'
                : line.startsWith('@@') || line.startsWith('diff ')
                ? 'text-sunlit'
                : 'text-regolith/80';
            return (
              <div key={i} className={`-mx-4 px-4 ${cls}`}>
                {line || ' '}
              </div>
            );
          })}
        </pre>
      );
    }
    return (
      <pre className="max-h-[540px] overflow-auto rounded-[4px] bg-void p-4 font-mono text-[0.6875rem] leading-5 text-regolith/85 ring-1 ring-white/10">
        {artifact.content}
      </pre>
    );
  };

  if (loading && !exportsMap) {
    return (
      <div className="flex items-center justify-center rounded-[6px] bg-void-2 py-16 font-mono text-[0.75rem] text-dust ring-1 ring-white/10">
        <Loader2 className="mr-2 size-4 animate-spin text-earth" />
        Generating CI/CD artifacts…
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
      <div className="space-y-2 xl:col-span-3">
        {Object.entries(EXPORT_META).map(([key, meta]) => {
          const active = key === activeKey;
          return (
            <button
              key={key}
              type="button"
              onClick={() => setActiveKey(key)}
              className={`flex w-full items-start gap-3 rounded-[4px] p-3.5 text-left ring-1 transition-colors ${
                active
                  ? 'bg-void-2 text-white ring-earth/55'
                  : 'bg-void-2/50 text-regolith/70 ring-white/10 hover:text-white hover:ring-white/25'
              }`}
            >
              <span className={`mt-0.5 ${active ? 'text-earth' : 'text-dust'}`}>{meta.icon}</span>
              <div>
                <div className="font-mono text-[0.6875rem] tracking-[0.12em] uppercase">{meta.label}</div>
                <div className="mt-0.5 text-[0.75rem] text-dust">{meta.desc}</div>
              </div>
            </button>
          );
        })}
      </div>

      <div className="rounded-[6px] bg-void-2 p-5 ring-1 ring-white/10 xl:col-span-9">
        {current && (
          <>
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div>
                <span className="font-mono text-[0.75rem] text-earth">{current.filename}</span>
                <span className="ml-3 font-mono text-[0.6875rem] text-dust">
                  {current.content.split('\n').length} lines
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1.5 rounded-[4px] px-3 py-1.5 font-mono text-[0.625rem] tracking-[0.14em] text-white uppercase ring-1 ring-white/20 hover:bg-white hover:text-void"
                >
                  {copied ? <Check className="size-3 text-earth" /> : <Copy className="size-3" />}
                  {copied ? 'Copied' : 'Copy'}
                </button>
                <button
                  type="button"
                  onClick={handleDownload}
                  className="inline-flex items-center gap-1.5 rounded-[4px] bg-white px-3 py-1.5 font-mono text-[0.625rem] tracking-[0.14em] text-void uppercase hover:bg-earth"
                >
                  <Download className="size-3" />
                  Download
                </button>
              </div>
            </div>
            {renderCode(current)}
          </>
        )}
      </div>
    </div>
  );
}
