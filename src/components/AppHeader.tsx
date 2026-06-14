import Link from "next/link";
import ThemeToggle from "./ThemeToggle";

/** The lock-shield mark used in the header + favicon. */
export function VaultMark({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden>
      <path
        d="M12 2.5l7 2.6v5.4c0 4.6-3 8.3-7 10.5-4-2.2-7-5.9-7-10.5V5.1l7-2.6z"
        fill="var(--accent-soft)"
        stroke="var(--accent)"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
      <rect x="8.5" y="11" width="7" height="5.5" rx="1.2" fill="var(--accent)" />
      <path d="M10 11V9.4a2 2 0 0 1 4 0V11" stroke="var(--accent)" strokeWidth="1.4" fill="none" />
    </svg>
  );
}

export default function AppHeader() {
  return (
    <header className="flex items-center justify-between">
      <Link href="/" className="flex items-center gap-2.5 no-underline">
        <VaultMark />
        <span className="font-display text-lg font-extrabold tracking-tight text-ink">
          Vault<span className="text-accent">Stuff</span>
        </span>
      </Link>
      <div className="flex items-center gap-2">
        <a
          href="https://stuffsuite.joshstorm.com"
          className="microtype no-underline hover:text-accent"
          target="_blank"
          rel="noreferrer"
        >
          part of the stuff suite
        </a>
        <ThemeToggle />
      </div>
    </header>
  );
}
