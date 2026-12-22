import {useCallback, useEffect, useState} from 'react';
import {Loader2} from 'lucide-react';
import {api} from './api';
import {Footer, Header} from './components/Chrome';
import {DemoSection} from './components/DemoSection';
import {Earthrise} from './components/Earthrise';
import {FlowStrip} from './components/FlowStrip';
import {MoreToolsSection} from './components/MoreToolsSection';
import {PitchGuideModal} from './components/PitchGuideModal';
import {ToastContainer, type ToastItem} from './components/ToastContainer';
import {WorkspaceSection} from './components/WorkspaceSection';
import {useReducedMotion} from './hooks/useReducedMotion';
import {startScroll} from './lib/scroll';
import type {
  EnforcementMode,
  IntentPreset,
  PolicyDocument,
  PolicyRule,
  TraceEvent,
  VerificationRun,
  WorkspaceAiStatus,
  WorkspaceResult,
} from './types';

export default function App() {
  const reduced = useReducedMotion();
  useEffect(() => startScroll(reduced), [reduced]);

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [showPitch, setShowPitch] = useState(false);

  const [mode, setMode] = useState<EnforcementMode>('off');
  const [policy, setPolicy] = useState<PolicyDocument | null>(null);
  const [policyYaml, setPolicyYaml] = useState('');
  const [presets, setPresets] = useState<IntentPreset[]>([]);
  const [latestRun, setLatestRun] = useState<VerificationRun | null>(null);
  const [baselineRun, setBaselineRun] = useState<VerificationRun | null>(null);
  const [enforcedRun, setEnforcedRun] = useState<VerificationRun | null>(null);
  const [traces, setTraces] = useState<TraceEvent[]>([]);
  const [aiStatus, setAiStatus] = useState<WorkspaceAiStatus>({configured: false, provider: null, model: null});
  const [workspaceResult, setWorkspaceResult] = useState<WorkspaceResult | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const notify = useCallback((type: ToastItem['type'], message: string) => {
    const id = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    setToasts((prev) => [...prev.slice(-2), {id, type, message}]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3400);
  }, []);

  const loadBootstrap = useCallback(async () => {
    try {
      const data = await api.bootstrap();
      setMode(data.mode);
      setPolicy(data.active_policy);
      setPolicyYaml(data.policy_yaml);
      setPresets(data.presets);
      setLatestRun(data.latest_run);
      setBaselineRun(data.baseline_run);
      setEnforcedRun(data.enforced_run);
      setTraces(data.traces);
      if (data.ai_status) setAiStatus(data.ai_status);
    } catch (e) {
      notify('error', e instanceof Error ? e.message : 'Could not connect to IntentLock backend');
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    loadBootstrap();
  }, [loadBootstrap]);

  const handleModeChange = async (next: EnforcementMode) => {
    setBusy(true);
    try {
      await api.setMode(next);
      setMode(next);
      notify(
        next === 'enforce' ? 'success' : 'info',
        next === 'enforce' ? 'Protection ON.' : next === 'shadow' ? 'Watch mode ON.' : 'Protection OFF.',
      );
    } catch (e) {
      notify('error', e instanceof Error ? e.message : 'Could not switch mode');
    } finally {
      setBusy(false);
    }
  };

  const handleCompile = async (payload: {name: string; intent_text: string; description?: string}) => {
    setBusy(true);
    try {
      const res = await api.compilePolicy(payload);
      setPolicy(res.policy);
      setPolicyYaml(res.yaml_dsl);
      notify('success', `Saved ${res.summary.rule_count} rules.`);
    } catch (e) {
      notify('error', e instanceof Error ? e.message : 'Could not compile rules');
    } finally {
      setBusy(false);
    }
  };

  const handleToggleRule = async (ruleId: string, enabled: boolean) => {
    try {
      const res = await api.toggleRule(ruleId, enabled);
      setPolicy(res.policy);
      setPolicyYaml(res.yaml_dsl);
    } catch (e) {
      notify('error', e instanceof Error ? e.message : 'Failed to toggle rule');
    }
  };

  const handleUpdateRule = async (ruleId: string, patch: {conditions?: PolicyRule['conditions']}) => {
    try {
      const res = await api.updateRule(ruleId, patch);
      setPolicy(res.policy);
      setPolicyYaml(res.yaml_dsl);
      notify('success', 'Updated limit.');
    } catch (e) {
      notify('error', e instanceof Error ? e.message : 'Failed to update limit');
    }
  };

  const handleScan = async () => {
    setBusy(true);
    try {
      const res = await api.verify();
      const run = res.run;
      setLatestRun(run);
      if (run.enforcement_mode === 'off') setBaselineRun(run);
      if (run.enforcement_mode === 'enforce') setEnforcedRun(run);
      notify(run.failed === 0 ? 'success' : 'info', run.failed === 0 ? 'All checks passed — 100% safe.' : `${run.failed} bugs found (${run.score}%).`);
    } catch (e) {
      notify('error', e instanceof Error ? e.message : 'Scan failed');
    } finally {
      setBusy(false);
    }
  };

  const handleProtectAndRescan = async () => {
    setBusy(true);
    try {
      const res = await api.enforceAndVerify();
      setMode(res.mode);
      setBaselineRun(res.baseline_run);
      setEnforcedRun(res.enforced_run);
      setLatestRun(res.enforced_run);
      notify('success', `Fixed: ${res.baseline_run.score}% → ${res.enforced_run.score}%.`);
    } catch (e) {
      notify('error', e instanceof Error ? e.message : 'Fix & re-scan failed');
    } finally {
      setBusy(false);
    }
  };

  const handleResetDemo = async () => {
    setBusy(true);
    try {
      await api.resetDemo();
      await loadBootstrap();
      notify('info', 'Demo reset.');
    } catch (e) {
      notify('error', e instanceof Error ? e.message : 'Reset failed');
    } finally {
      setBusy(false);
    }
  };

  if (loading || !policy) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-void text-regolith">
        <div className="flex items-center gap-3 font-mono text-label uppercase">
          <Loader2 className="size-4 animate-spin text-earth" />
          Loading IntentLock…
        </div>
      </div>
    );
  }

  return (
    <>
      <Header mode={mode} busy={busy} onModeChange={handleModeChange} />
      <main>
        <Earthrise mode={mode} score={latestRun?.score ?? null} />
        <FlowStrip />
        <WorkspaceSection
          aiStatus={aiStatus}
          onPolicySynced={(nextPolicy, nextYaml) => {
            setPolicy(nextPolicy);
            setPolicyYaml(nextYaml);
          }}
          onWorkspaceResult={(nextResult) => {
            setWorkspaceResult(nextResult);
            setTimeout(() => {
              document.getElementById('demo')?.scrollIntoView({behavior: 'smooth', block: 'start'});
            }, 120);
          }}
          onNotify={notify}
        />
        <DemoSection
          mode={mode}
          busy={busy}
          latestRun={latestRun}
          baselineRun={baselineRun}
          enforcedRun={enforcedRun}
          traces={traces}
          uploadedResult={workspaceResult}
          onJumpToUpload={() => {
            document.getElementById('workspace')?.scrollIntoView({behavior: 'smooth', block: 'start'});
          }}
          onModeChange={handleModeChange}
          onScan={handleScan}
          onProtectAndRescan={handleProtectAndRescan}
          onTracesChange={setTraces}
          onNotify={notify}
        />
        <MoreToolsSection
          policy={policy}
          policyYaml={policyYaml}
          presets={presets}
          latestRun={latestRun}
          busy={busy}
          onCompile={handleCompile}
          onToggleRule={handleToggleRule}
          onUpdateRule={handleUpdateRule}
          onNotify={notify}
        />
      </main>
      <Footer onOpenPitch={() => setShowPitch(true)} onReset={handleResetDemo} busy={busy} />
      <PitchGuideModal open={showPitch} onClose={() => setShowPitch(false)} />
      <ToastContainer toasts={toasts} onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))} />
    </>
  );
}
