export function Logo() {
  return (
    <svg viewBox="0 0 64 64" fill="none" aria-hidden>
      <defs>
        <linearGradient id="logo-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#f0444f" />
          <stop offset="0.55" stopColor="#a259f7" />
          <stop offset="1" stopColor="#2f6df0" />
        </linearGradient>
      </defs>
      <path d="M32 4 56 13v18c0 15-10.4 26.4-24 30C18.4 57.4 8 46 8 31V13L32 4Z" stroke="url(#logo-g)" strokeWidth="3.4" strokeLinejoin="round" fill="rgba(15,25,55,.85)" />
      <rect x="23" y="29" width="18" height="14" rx="3" stroke="#fff" strokeWidth="2.8" />
      <path d="M27 29v-4a5 5 0 0 1 10 0v4" stroke="#fff" strokeWidth="2.8" />
    </svg>
  );
}
