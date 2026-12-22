import {stepsStrip} from '../content';
import {useReveals} from '../hooks/useReveals';

/**
 * 4-card visual overview showing how the software works right after the
 * landing animation.
 */
export function FlowStrip() {
  const ref = useReveals<HTMLElement>();

  return (
    <section
      ref={ref}
      id="flow"
      aria-label="How it works"
      className="relative border-t border-white/10 bg-void px-4 py-20 sm:px-6 md:px-[6vw] md:py-24"
    >
      <div className="flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between" data-reveal>
        <p className="font-mono text-label text-earth uppercase">How it works</p>
        <p className="font-mono text-[0.6875rem] text-dust uppercase">4 simple steps</p>
      </div>

      <ol className="mt-10 grid grid-cols-2 gap-4 lg:grid-cols-4 lg:gap-5">
        {stepsStrip.map((step, i) => (
          <li
            key={step.tag}
            data-reveal
            style={{transitionDelay: `${i * 70}ms`}}
            className="group"
          >
            <div className="relative aspect-[4/3] overflow-hidden rounded-[6px] bg-void-2 ring-1 ring-white/10">
              <img
                src={step.image}
                alt={step.title}
                loading="lazy"
                decoding="async"
                className="size-full object-cover transition-transform duration-700 group-hover:scale-105"
              />
              <span className="absolute top-2.5 left-2.5 rounded-[3px] bg-void/75 px-2 py-0.5 font-mono text-[0.625rem] tracking-[0.14em] text-earth backdrop-blur">
                {step.tag}
              </span>
            </div>
            <p className="mt-3 font-display text-[0.875rem] tracking-[0.08em] text-white uppercase">{step.title}</p>
            <p className="mt-1 text-[0.8125rem] leading-snug text-dust">{step.body}</p>
          </li>
        ))}
      </ol>
    </section>
  );
}
