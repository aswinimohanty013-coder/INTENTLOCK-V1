import {useEffect, useState} from 'react';
import {Check, Code2, FileSearch, Loader2, RefreshCw, Upload, X} from 'lucide-react';
import {api} from '../api';
import type {StaticAuditResponse} from '../types';
import {MethodBadge, SeverityBadge} from './ui';

const SAMPLE_FASTAPI = `from fastapi import FastAPI, Request
app = FastAPI()

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.get("/admin/secrets")
async def admin_secrets():
    return {"api_key": "sk_live_demo", "password_hash": "$2b$12$..."}

@app.get("/invoices/{invoice_id}")
async def read_invoice(invoice_id: str, request: Request):
    return {"invoice_id": invoice_id, "ssn": "XXX-XX-1111"}

@app.post("/webhooks/test")
async def fire_webhook(url: str):
    import httpx
    return httpx.post(url).text
`;

export function CodeAuditView({onNotify}: {onNotify: (type: 'success' | 'error', msg: string) => void}) {
  const [audit, setAudit] = useState<StaticAuditResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);
  const [showCustom, setShowCustom] = useState(false);
  const [customMode, setCustomMode] = useState<'python' | 'openapi'>('python');
  const [customText, setCustomText] = useState(SAMPLE_FASTAPI);

  const loadDefault = async () => {
    setLoading(true);
    try {
      const res = await api.auditTarget();
      setAudit(res);
      setSelectedIdx(res.routes.length ? 0 : null);
    } catch (e) {
      onNotify('error', e instanceof Error ? e.message : 'Failed to run static AST audit');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDefault();
  }, []);

  const runCustomAudit = async () => {
    setLoading(true);
    try {
      if (customMode === 'openapi') {
        const parsed = JSON.parse(customText);
        const res = await api.auditCustom({openapi_spec: parsed, filename: 'custom_openapi.json'});
        setAudit(res);
        setSelectedIdx(res.routes.length ? 0 : null);
        onNotify('success', `Audited ${res.routes.length} routes from OpenAPI spec.`);
      } else {
        const res = await api.auditCustom({code: customText, filename: 'custom_fastapi.py'});
        setAudit(res);
        setSelectedIdx(res.routes.length ? 0 : null);
        onNotify('success', `Audited ${res.routes.length} FastAPI routes via Python AST.`);
      }
      setShowCustom(false);
    } catch (e) {
      onNotify('error', e instanceof Error ? e.message : 'Could not parse input');
    } finally {
      setLoading(false);
    }
  };

  const guardDot = (ok: boolean) =>
    ok ? (
      <span className="inline-flex size-5 items-center justify-center rounded-[3px] bg-earth/15 text-earth">
        <Check className="size-3" />
      </span>
    ) : (
      <span className="inline-flex size-5 items-center justify-center rounded-[3px] bg-rose-300/15 text-rose-300">
        <X className="size-3" />
      </span>
    );

  const selected = selectedIdx !== null && audit ? audit.routes[selectedIdx] : null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
        <div>
          <h3 className="font-display text-[1rem] tracking-[0.08em] text-white uppercase">Static AST &amp; Route Auth Matrix</h3>
          <p className="mt-1 text-[0.8125rem] text-dust">
            Parses Python FastAPI handlers via <code className="font-mono text-earth">ast</code> or OpenAPI JSON specs.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setShowCustom((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-[4px] px-3.5 py-2 font-mono text-[0.625rem] tracking-[0.14em] text-regolith uppercase ring-1 ring-white/20 hover:text-white"
          >
            <Upload className="size-3.5" />
            Custom source
          </button>
          <button
            type="button"
            onClick={loadDefault}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-[4px] bg-white px-3.5 py-2 font-mono text-[0.625rem] tracking-[0.14em] text-void uppercase hover:bg-earth disabled:opacity-50"
          >
            {loading ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
            Scan NovaPay
          </button>
        </div>
      </div>

      {showCustom && (
        <div className="space-y-3 rounded-[6px] bg-void-2 p-5 ring-1 ring-white/10">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1 rounded-[4px] bg-void p-0.5 ring-1 ring-white/10">
              <button
                type="button"
                onClick={() => setCustomMode('python')}
                className={`rounded-[3px] px-2.5 py-1 font-mono text-[0.625rem] uppercase ${
                  customMode === 'python' ? 'bg-white text-void' : 'text-dust hover:text-white'
                }`}
              >
                Python AST
              </button>
              <button
                type="button"
                onClick={() => setCustomMode('openapi')}
                className={`rounded-[3px] px-2.5 py-1 font-mono text-[0.625rem] uppercase ${
                  customMode === 'openapi' ? 'bg-white text-void' : 'text-dust hover:text-white'
                }`}
              >
                OpenAPI JSON
              </button>
            </div>
            <button type="button" onClick={() => setShowCustom(false)} className="text-dust hover:text-white">
              <X className="size-4" />
            </button>
          </div>
          <textarea
            value={customText}
            onChange={(e) => setCustomText(e.target.value)}
            rows={9}
            className="w-full rounded-[4px] bg-void p-3 font-mono text-[0.6875rem] text-earth/90 ring-1 ring-white/15 outline-none focus:ring-earth"
          />
          <button
            type="button"
            onClick={runCustomAudit}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-[4px] bg-earth px-4 py-2 font-mono text-[0.625rem] tracking-[0.14em] text-void uppercase hover:bg-white"
          >
            <FileSearch className="size-3.5" />
            Analyze routes
          </button>
        </div>
      )}

      {audit && (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            {[
              {label: 'Routes', val: audit.summary.total_routes, cls: 'text-white'},
              {label: 'Protected', val: audit.summary.protected_routes, cls: 'text-earth'},
              {label: 'Missing auth', val: audit.summary.unprotected_routes, cls: 'text-rose-300'},
              {label: 'Sensitive', val: audit.summary.sensitive_routes, cls: 'text-sunlit'},
              {label: 'Critical', val: audit.summary.severity_counts.critical ?? 0, cls: 'text-rose-300'},
            ].map((s) => (
              <div key={s.label} className="rounded-[6px] bg-void-2 px-4 py-3.5 ring-1 ring-white/10">
                <p className="font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase">{s.label}</p>
                <p className={`mt-1.5 font-display text-[1.5rem] tabular-nums ${s.cls}`}>{s.val}</p>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            <div className="overflow-hidden rounded-[6px] bg-void-2 ring-1 ring-white/10 xl:col-span-8">
              <div className="flex items-center justify-between border-b border-white/10 px-4 py-3 font-mono text-[0.6875rem] text-dust">
                <span className="text-regolith">{audit.source_label}</span>
                <span>Select a route</span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[0.75rem]">
                  <thead>
                    <tr className="border-b border-white/10 font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase">
                      <th className="px-4 py-2.5 font-normal">Endpoint</th>
                      <th className="px-2 py-2.5 text-center font-normal">Auth</th>
                      <th className="px-2 py-2.5 text-center font-normal">RBAC</th>
                      <th className="px-2 py-2.5 text-center font-normal">Tenant</th>
                      <th className="px-2 py-2.5 text-center font-normal">Rate</th>
                      <th className="px-3 py-2.5 font-normal">Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {audit.routes.map((r, idx) => (
                      <tr
                        key={`${r.method}-${r.path}-${idx}`}
                        onClick={() => setSelectedIdx(idx)}
                        className={`cursor-pointer transition-colors ${
                          selectedIdx === idx ? 'bg-earth/[0.08]' : 'hover:bg-white/[0.02]'
                        }`}
                      >
                        <td className="px-4 py-2.5">
                          <div className="flex items-center gap-2.5">
                            <MethodBadge method={r.method} />
                            <div>
                              <div className="font-mono text-[0.75rem] text-white">{r.path}</div>
                              <div className="font-mono text-[0.625rem] text-dust">
                                {r.handler_name} · L{r.line_number}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="px-2 py-2.5 text-center">{guardDot(r.auth_guard_detected)}</td>
                        <td className="px-2 py-2.5 text-center">{guardDot(r.role_guard_detected)}</td>
                        <td className="px-2 py-2.5 text-center">{guardDot(r.tenant_guard_detected)}</td>
                        <td className="px-2 py-2.5 text-center">{guardDot(r.rate_limit_detected)}</td>
                        <td className="px-3 py-2.5">
                          <SeverityBadge severity={r.risk_level} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-[6px] bg-void-2 p-5 ring-1 ring-white/10 xl:col-span-4">
              {selected ? (
                <div className="space-y-4">
                  <div className="flex items-center gap-2">
                    <Code2 className="size-4 text-earth" />
                    <span className="font-mono text-[0.75rem] text-white">
                      {selected.method} {selected.path}
                    </span>
                  </div>
                  <div className="space-y-2">
                    {selected.findings.map((f, i) => (
                      <div key={i} className="rounded-[4px] bg-void px-3 py-2 text-[0.75rem] leading-relaxed text-regolith/85 ring-1 ring-white/10">
                        {f}
                      </div>
                    ))}
                  </div>
                  {selected.sensitive_fields_referenced.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {selected.sensitive_fields_referenced.map((s) => (
                        <span key={s} className="rounded-[3px] bg-rose-300/10 px-2 py-0.5 font-mono text-[0.625rem] text-rose-300 ring-1 ring-rose-300/30">
                          {s}
                        </span>
                      ))}
                    </div>
                  )}
                  <div>
                    <p className="mb-1.5 font-mono text-[0.625rem] tracking-[0.14em] text-dust uppercase">
                      Excerpt · L{selected.line_number}
                    </p>
                    <pre className="max-h-72 overflow-auto rounded-[4px] bg-void p-3 font-mono text-[0.625rem] leading-5 text-earth/85 ring-1 ring-white/10">
                      {selected.source_excerpt}
                    </pre>
                  </div>
                </div>
              ) : (
                <div className="flex h-full items-center justify-center font-mono text-[0.6875rem] text-dust uppercase">
                  Select a route
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
