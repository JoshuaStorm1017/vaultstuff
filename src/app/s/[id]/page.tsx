import type { Metadata } from "next";
import AppHeader from "@/components/AppHeader";
import RevealSecret from "@/components/RevealSecret";

// No indexing of secret links, ever. (They shouldn't be crawlable anyway, but be
// explicit.) Also, nothing about the secret is rendered server-side — the page
// is a thin shell; all fetching + decryption happens client-side in the browser,
// where the #fragment key lives.
export const metadata: Metadata = {
  title: "Open a one-time secret",
  robots: { index: false, follow: false },
};

export const dynamic = "force-dynamic";

export default async function SecretPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <main className="app min-h-dvh">
      <div className="mx-auto max-w-xl px-5 py-8 sm:py-14">
        <AppHeader />
        <div className="mt-10">
          <RevealSecret id={id} />
        </div>
        <footer className="mt-10 pt-6 row-line text-center">
          <p className="text-xs text-muted">
            VaultStuff — end-to-end-encrypted, one-time secrets. The key never leaves your browser.
          </p>
        </footer>
      </div>
    </main>
  );
}
