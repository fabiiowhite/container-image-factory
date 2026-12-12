/** Container Image Factory mark: a container cube on a blue-to-green tile (built, then made clean). */
export function Logo({ size = 26 }: { size?: number }) {
  return <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
    <defs><linearGradient id="cif-mark" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#7ea6f2" /><stop offset="1" stopColor="#5fcf9f" /></linearGradient></defs>
    <rect width="32" height="32" rx="8" fill="url(#cif-mark)" />
    <g fill="none" stroke="#0c0e12" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round">
      <path d="M16 7 24.5 11.75v8.5L16 25l-8.5-4.75v-8.5z" />
      <path d="M7.5 11.75 16 16.5l8.5-4.75M16 16.5V25" />
    </g>
  </svg>;
}
