import Link from "next/link";
import { VaultMark } from "@/components/AppHeader";

export default function NotFound() {
  return (
    <main className="app min-h-dvh flex flex-col items-center justify-center gap-4 px-6 text-center">
      <div className="opacity-70">
        <VaultMark size={36} />
      </div>
      <div className="font-display text-5xl font-extrabold tracking-tight text-ink">404</div>
      <p className="text-muted max-w-[36ch] leading-relaxed">
        Nothing here. A secret link, if it ever existed, lives at <span className="mono">/s/&lt;id&gt;#&lt;key&gt;</span> —
        and once read, it’s gone for good.
      </p>
      <Link href="/" className="btn btn-accent">
        Send a one-time secret
      </Link>
    </main>
  );
}
