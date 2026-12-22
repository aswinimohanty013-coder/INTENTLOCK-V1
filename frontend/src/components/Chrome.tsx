import {useState, type MouseEvent} from 'react';
import {brand, nav} from '../content';
import {scrollToHash} from '../lib/scroll';
import type {EnforcementMode} from '../types';
import {TargetModeToggle} from './TargetModeToggle';

function go(e: MouseEvent<HTMLAnchorElement>, then?: () => void) {
  const hash = e.currentTarget.getAttribute('href');
  if (!hash?.startsWith('#')) return;
  e.preventDefault();
  then?.();
  scrollToHash(hash);
}

function Crescent({className = ''}: {className?: string}) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className}>
      <path d="M15.5 3.2A9 9 0 1 0 20.8 16 7.2 7.2 0 0 1 15.5 3.2Z" fill="currentColor" />
    </svg>
  );
}

export function Header({
  mode,
  busy,
  onModeChange,
}: {
  mode: EnforcementMode;
  busy: boolean;
  onModeChange: (next: EnforcementMode) => void;
}) {
  const [open, setOpen] = useState(false);

  return (
    <header className="fixed inset-x-0 top-0 z-50 text-white">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 h-20 bg-gradient-to-b from-void/85 via-void/40 to-transparent"
      />
      <div className="relative flex items-center justify-between gap-4 px-4 pt-4 sm:px-6 sm:pt-5 md:px-[3vw]">
        <a
          href="#top"
          onClick={(e) => go(e)}
          className="flex shrink-0 items-center gap-2.5"
          aria-label={`${brand.name} — back to top`}
        >
          <Crescent className="size-4.5 text-earth" />
          <span className="font-display text-[0.875rem] tracking-[0.32em]">{brand.wordmark}</span>
        </a>

        <nav aria-label="Primary" className="hidden items-center gap-7 md:flex">
          {nav.map((item) => (
            <a
              key={item.href}
              href={item.href}
              onClick={(e) => go(e)}
              className="font-mono text-label text-white/75 uppercase transition-colors hover:text-white"
            >
              {item.label}
            </a>
          ))}
          <TargetModeToggle mode={mode} busy={busy} onChange={onModeChange} />
          <a
            href="#workspace"
            onClick={(e) => go(e)}
            className="rounded-[4px] bg-white px-4 py-2 font-mono text-label text-void uppercase transition-colors hover:bg-earth"
          >
            Start
          </a>
        </nav>

        <div className="flex items-center gap-3 md:hidden">
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            aria-expanded={open}
            aria-controls="menu"
            className="font-mono text-label uppercase"
          >
            {open ? 'Close' : 'Menu'}
          </button>
        </div>
      </div>

      <div
        id="menu"
        aria-hidden={!open}
        className={`fixed inset-0 -z-10 flex flex-col justify-center gap-6 bg-void/95 px-6 backdrop-blur-xl transition-opacity md:hidden ${
          open ? 'visible opacity-100' : 'pointer-events-none invisible opacity-0'
        }`}
      >
        {nav.map((item, i) => (
          <a
            key={item.href}
            href={item.href}
            tabIndex={open ? 0 : -1}
            onClick={(e) => go(e, () => setOpen(false))}
            className="flex items-baseline gap-4 font-display text-[1.625rem] tracking-[0.14em] uppercase"
          >
            <span className="font-mono text-label text-earth">0{i + 1}</span>
            {item.label}
          </a>
        ))}
        <div className="mt-4 border-t border-white/10 pt-6">
          <p className="mb-3 font-mono text-label text-dust uppercase">Demo guard</p>
          <TargetModeToggle mode={mode} busy={busy} onChange={onModeChange} />
        </div>
      </div>
    </header>
  );
}

export function Footer({
  onOpenPitch,
  onReset,
  busy,
}: {
  onOpenPitch: () => void;
  onReset: () => void;
  busy: boolean;
}) {
  return (
    <footer className="relative z-10 border-t border-white/10 bg-void px-4 py-8 sm:px-6 md:px-[6vw]">
      <div className="flex flex-col gap-4 font-mono text-label text-regolith/55 uppercase md:flex-row md:items-center md:justify-between">
        <span className="flex items-center gap-2.5 text-white/80">
          <Crescent className="size-4 text-earth" />
          {brand.wordmark} · {brand.tagline}
        </span>

        <div className="flex flex-wrap items-center gap-6">
          <button type="button" onClick={onOpenPitch} className="uppercase transition-colors hover:text-earth">
            Pitch tips
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={onReset}
            className="uppercase transition-colors hover:text-white disabled:opacity-40"
          >
            Reset demo
          </button>
        </div>

        <a href="#top" onClick={(e) => go(e)} className="transition-colors hover:text-white">
          Back to top ↑
        </a>
      </div>
    </footer>
  );
}
