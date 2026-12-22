/**
 * Concise, first-time-user friendly copy for IntentLock.
 */

export const brand = {
  name: 'IntentLock',
  wordmark: 'INTENTLOCK',
  tagline: 'CraftNCode · D³ Fest',
};

export const nav = [
  {label: 'How it works', href: '#flow'},
  {label: 'Upload', href: '#workspace'},
  {label: 'Demo', href: '#demo'},
  {label: 'More', href: '#more'},
];

export const hero = {
  title: 'INTENTLOCK',
  kicker: 'Upgrade security & privacy files',
  site: 'Security · Privacy · Offline AST',
};

export const stepsStrip = [
  {
    tag: '01',
    title: 'Drop security files',
    body: 'Pick a folder or security & privacy files only.',
    image: '/media/cards/m1-launch.webp',
  },
  {
    tag: '02',
    title: 'Say what to do',
    body: 'Type what policy, auth, or privacy rule to upgrade.',
    image: '/media/cards/m2-orbit.webp',
  },
  {
    tag: '03',
    title: 'Run & upgrade',
    body: 'Scan files, generate diffs, and patch safely.',
    image: '/media/cards/m3-base.webp',
  },
  {
    tag: '04',
    title: 'Check & download',
    body: 'Review results and download ZIP, YAML, and tests.',
    image: '/media/cards/m4-walk.webp',
  },
];

export const modesMeta = [
  {
    mode: 'off' as const,
    name: 'Baseline',
    label: 'OFF',
    orbits: 1,
    lines: ['Shows raw bugs', 'No blocking yet'],
    cta: 'Use OFF',
  },
  {
    mode: 'enforce' as const,
    name: 'Protect',
    label: 'ON',
    orbits: 2,
    lines: ['Blocks attacks', 'Hides leaked secrets'],
    cta: 'Turn ON',
    featured: true,
  },
  {
    mode: 'shadow' as const,
    name: 'Monitor',
    label: 'Watch',
    orbits: 3,
    lines: ['Logs alerts only', 'Zero user disruption'],
    cta: 'Use Watch',
  },
];
