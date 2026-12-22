import {useEffect, useRef} from 'react';
import {hero} from '../content';
import {useReducedMotion} from '../hooks/useReducedMotion';
import {clamp, easeOutCubic, lerp, pinProgress, range} from '../lib/math';
import {onFrame} from '../lib/scroll';
import type {EnforcementMode} from '../types';

/**
 * Slimmed Earthrise hero (185svh). Same six-layer parallax and cosmic dust
 * canvas, shortened so first-time users reach the upload workspace quickly.
 */

const STAGE_VH = 185;

type LayerName = 'sky' | 'earth' | 'moonscape' | 'frame' | 'astronaut' | 'ground';
const ORDER: LayerName[] = ['sky', 'earth', 'moonscape', 'frame', 'astronaut', 'ground'];
const FIT = 'absolute inset-0 size-full object-cover object-[58%_50%] md:object-center';
type Mote = {x: number; y: number; r: number; s: number; a: number};

export function Earthrise({
  mode,
  score,
}: {
  mode: EnforcementMode;
  score: number | null;
}) {
  const rootRef = useRef<HTMLElement>(null);
  const layerRefs = useRef<Partial<Record<LayerName, HTMLDivElement>>>({});
  const veilRef = useRef<HTMLDivElement>(null);
  const dustRef = useRef<HTMLCanvasElement>(null);
  const titleRef = useRef<HTMLDivElement>(null);
  const hudRef = useRef<HTMLDivElement>(null);
  const elevRef = useRef<HTMLSpanElement>(null);
  const reduced = useReducedMotion();
  const reducedRef = useRef(reduced);
  reducedRef.current = reduced;

  useEffect(() => {
    const c = dustRef.current!;
    const sync = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      c.width = Math.round(c.clientWidth * dpr);
      c.height = Math.round(c.clientHeight * dpr);
    };
    sync();
    const ro = new ResizeObserver(sync);
    ro.observe(c);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const canvas = dustRef.current!;
    const ctx = canvas.getContext('2d')!;
    let seed = 11;
    const rand = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
    const motes: Mote[] = Array.from({length: 120}, () => ({
      x: rand(),
      y: rand(),
      r: 0.4 + rand() * 1.5,
      s: 0.3 + rand(),
      a: 0.2 + rand() * 0.6,
    }));
    let lastP = -1;
    let lastTime = 0;

    const set = (name: LayerName, y: number, scale = 1, opacity = 1) => {
      const el = layerRefs.current[name];
      if (!el) return;
      el.style.transform = `translate3d(0, ${y}vh, 0) scale(${scale})`;
      el.style.opacity = String(opacity);
    };

    return onFrame((time) => {
      const dt = lastTime ? Math.min(0.1, (time - lastTime) / 1000) : 1 / 60;
      lastTime = time;
      const root = rootRef.current;
      if (!root) return;
      const {p, rect} = pinProgress(root);
      if (rect.bottom < 0) return;

      const veil = 1 - range(p, 0, 0.22);
      if (veil > 0.001) {
        const w = canvas.clientWidth;
        const h = canvas.clientHeight;
        const dpr = canvas.width / Math.max(1, w);
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, w, h);
        ctx.fillStyle = '#dfe6f2';
        for (const m of motes) {
          if (!reducedRef.current) {
            m.x += 0.006 * m.s * dt;
            m.y -= 0.004 * m.s * dt;
            if (m.x > 1) m.x -= 1;
            if (m.y < 0) m.y += 1;
          }
          ctx.globalAlpha = m.a * veil;
          ctx.beginPath();
          ctx.arc(m.x * w, (m.y - p * 0.6) * h, m.r * (1 + p * 3.5), 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.globalAlpha = 1;
      }

      if (Math.abs(p - lastP) < 0.00005) return;
      lastP = p;

      const exit = range(p, 0.72, 1);
      const settle = easeOutCubic(range(p, 0, 0.55));

      veilRef.current!.style.opacity = String(veil);
      veilRef.current!.style.transform = `translate3d(0, ${-range(p, 0, 0.22) * 20}vh, 0) scale(${1 + range(p, 0, 0.22) * 0.2})`;
      canvas.style.opacity = String(veil);

      set('sky', lerp(0, -5, p), lerp(1.12, 1, settle));
      const rise = easeOutCubic(range(p, 0.06, 0.56));
      set('earth', lerp(30, 0, rise) - exit * 10, lerp(0.92, 1, rise));
      set('moonscape', lerp(8, 0, settle) - exit * 24);
      const rim = easeOutCubic(range(p, 0.28, 0.62));
      set('frame', -exit * 40, lerp(1.55, 1, rim), rim);
      const up = easeOutCubic(range(p, 0.36, 0.66));
      set('astronaut', lerp(26, 0, up) - exit * 54, 1, clamp(up * 2));
      const ground = easeOutCubic(range(p, 0.34, 0.64));
      set('ground', lerp(34, 0, ground) - exit * 74);

      const tIn = easeOutCubic(range(p, 0.1, 0.3));
      const tOut = range(p, 0.56, 0.7);
      const title = titleRef.current!;
      title.style.opacity = String(tIn * (1 - tOut));
      title.style.letterSpacing = `${lerp(0.5, 0.24, tIn)}em`;
      title.style.transform = `translate3d(0, ${-p * 5}vh, 0)`;
      title.style.filter = tIn < 0.99 ? `blur(${(1 - tIn) * 8}px)` : '';

      hudRef.current!.style.opacity = String(range(p, 0.04, 0.14) * (1 - range(p, 0.66, 0.8)));
      elevRef.current!.textContent = `${(rise * 12.4).toFixed(1)}°`;
    });
  }, []);

  const modeLabel = mode === 'enforce' ? 'ON' : mode === 'shadow' ? 'Watch' : 'OFF';
  const modeColor = mode === 'enforce' ? 'text-earth' : mode === 'shadow' ? 'text-sunlit' : 'text-rose-300';

  const layer = (name: LayerName) => (
    <div
      key={name}
      ref={(el) => {
        if (el) layerRefs.current[name] = el;
      }}
      className="absolute inset-0 will-change-transform"
    >
      <picture>
        <source media="(max-width: 767px)" srcSet={`/layers/m/${name}.webp`} />
        <img
          src={`/layers/d/${name}.webp`}
          alt=""
          aria-hidden="true"
          className={FIT}
          decoding="async"
          fetchPriority={name === 'sky' ? 'high' : 'auto'}
        />
      </picture>
      {name === 'ground' && <div className="absolute inset-x-0 top-full h-[110vh] bg-void" />}
    </div>
  );

  return (
    <section id="top" ref={rootRef} aria-label="IntentLock overview" className="relative" style={{height: `${STAGE_VH}svh`}}>
      <div className="sticky top-0 h-screen-s overflow-hidden bg-void">
        {ORDER.slice(0, 3).map((n) => layer(n))}

        <div ref={titleRef} aria-hidden="true" className="pointer-events-none absolute inset-x-0 top-[26%] text-center md:top-[30%]" style={{opacity: 0}}>
          <p className="font-display text-hero text-white [text-shadow:0_4px_40px_rgb(0_0_0/0.55)]" style={{marginRight: '-0.24em'}}>
            {hero.title}
          </p>
          <p className="mt-4 font-mono text-label text-regolith/85 uppercase">{hero.kicker}</p>
        </div>

        {ORDER.slice(3).map((n) => layer(n))}

        {/* Clean entry veil with direct CTA */}
        <div
          ref={veilRef}
          aria-hidden="false"
          className="pointer-events-none absolute inset-0"
          style={{
            background:
              'radial-gradient(60% 50% at 30% 40%, rgba(170,184,210,0.48), transparent 70%), radial-gradient(50% 60% at 75% 60%, rgba(120,140,180,0.42), transparent 70%), radial-gradient(80% 80% at 50% 50%, rgba(20,26,40,0.85), rgba(5,7,12,0.95))',
          }}
        >
          <div className="pointer-events-none absolute inset-x-0 top-1/2 -translate-y-1/2 px-6 text-center">
            <h1 className="font-display text-[clamp(1.6rem,4.4vw,3.6rem)] tracking-[0.28em] text-white uppercase" style={{marginRight: '-0.28em'}}>
              {hero.title}
            </h1>
            <p className="mx-auto mt-5 max-w-lg text-body text-regolith/80">
              Upload security and privacy files from your app or folder, describe the upgrade you want in plain English, and download patched configs, diffs, and policy tests.
            </p>
            <p className="mt-10 font-mono text-[0.6875rem] tracking-[0.42em] text-regolith/70 uppercase" style={{marginRight: '-0.42em'}}>
              Scroll to explore
            </p>
            <span aria-hidden="true" className="mt-4 inline-block animate-bounce text-regolith/70 motion-reduce:animate-none">
              ↓
            </span>
          </div>
        </div>
        <canvas ref={dustRef} aria-hidden="true" className="pointer-events-none absolute inset-0 size-full" />

        {/* Corner-bracket HUD */}
        <div
          ref={hudRef}
          aria-hidden="true"
          className="pointer-events-none absolute inset-4 font-mono text-[0.625rem] tracking-[0.14em] text-regolith/75 uppercase sm:inset-6 md:text-label"
          style={{opacity: 0}}
        >
          <div className="brackets absolute inset-0 text-regolith/40" />
          <div className="absolute top-16 left-3 md:top-20 md:left-4">
            <p className="text-regolith/50">
              Demo guard <span className={modeColor}>{modeLabel}</span>
              {score !== null ? ` · ${score}% safe` : ''}
            </p>
          </div>
          <div className="absolute top-16 right-3 text-right md:top-20 md:right-4">
            <p>
              Horizon <span ref={elevRef} className="text-earth">0.0°</span>
            </p>
          </div>
          <div className="absolute bottom-3 left-3 md:bottom-4 md:left-4">{hero.site}</div>
          <div className="absolute right-3 bottom-3 md:right-4 md:bottom-4">Scroll ↓</div>
        </div>
      </div>
    </section>
  );
}
