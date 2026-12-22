import type {EnforcementMode} from '../types';

export function TargetModeToggle({
  mode,
  busy,
  onChange,
}: {
  mode: EnforcementMode;
  busy: boolean;
  onChange: (mode: EnforcementMode) => void;
}) {
  const options: Array<{value: EnforcementMode; label: string; hint: string; activeCls: string}> = [
    {value: 'off', label: 'OFF', hint: 'Bypass protection (show real bugs)', activeCls: 'bg-rose-300/20 text-rose-200'},
    {value: 'shadow', label: 'Watch', hint: 'Log alerts only without blocking', activeCls: 'bg-sunlit/20 text-sunlit'},
    {value: 'enforce', label: 'ON', hint: 'Block attacks and redact secrets', activeCls: 'bg-earth text-void'},
  ];

  return (
    <div
      className="inline-flex items-center gap-0.5 rounded-[4px] bg-void/70 p-0.5 ring-1 ring-white/15 backdrop-blur"
      role="group"
      aria-label="Protection mode"
    >
      {options.map((opt) => {
        const active = mode === opt.value;
        return (
          <button
            key={opt.value}
            type="button"
            disabled={busy}
            title={opt.hint}
            aria-pressed={active}
            onClick={() => onChange(opt.value)}
            className={`rounded-[3px] px-2.5 py-1 font-mono text-[0.625rem] tracking-[0.14em] uppercase transition-colors disabled:opacity-50 ${
              active ? opt.activeCls : 'text-regolith/65 hover:text-white'
            }`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
