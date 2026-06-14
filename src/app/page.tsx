import AppHeader from "@/components/AppHeader";
import CreateSecret from "@/components/CreateSecret";

export default function Home() {
  return (
    <main className="app min-h-dvh">
      <div className="mx-auto max-w-2xl px-5 py-8 sm:py-12">
        <AppHeader />

        <section className="mt-10 mb-7 text-center">
          <h1 className="font-display text-3xl sm:text-4xl font-extrabold tracking-tight text-ink leading-tight">
            Send a secret that <span className="text-accent">self-destructs</span>.
          </h1>
          <p className="mt-3 text-ink-soft max-w-[52ch] mx-auto leading-relaxed">
            Share a password, key, or note as a one-time, end-to-end-encrypted link. It’s encrypted in your
            browser, read once, then gone. <strong className="text-ink">Zero-knowledge</strong> — our server
            never sees the contents or the key.
          </p>
        </section>

        <CreateSecret />

        {/* How it works */}
        <section className="mt-12">
          <h2 className="font-display text-xl font-bold text-ink mb-4">How it works</h2>
          <ol className="grid gap-3">
            {[
              [
                "Your browser generates a key and encrypts the secret",
                "A random 256-bit AES-GCM key is created locally. Your plaintext is encrypted before anything leaves the page.",
              ],
              [
                "Only ciphertext is sent — the key goes in the link’s #fragment",
                "We store the ciphertext + IV. The key is placed after the # in /s/[id]#key. Browsers never transmit the fragment, so the key never reaches our server or its logs.",
              ],
              [
                "The recipient opens the link and decrypts locally",
                "Their browser fetches the ciphertext, reads the key from the URL, and decrypts in-page. Then the secret is destroyed — server-side, atomically.",
              ],
            ].map(([title, body], i) => (
              <li key={i} className="card p-4 flex gap-3.5 items-start">
                <span className="mono shrink-0 w-7 h-7 grid place-items-center rounded-lg bg-accent-soft text-accent text-sm font-bold">
                  {i + 1}
                </span>
                <div>
                  <div className="font-semibold text-ink text-sm">{title}</div>
                  <div className="text-sm text-muted mt-0.5 leading-relaxed">{body}</div>
                </div>
              </li>
            ))}
          </ol>
        </section>

        {/* Why zero-knowledge / threat model */}
        <section className="mt-8">
          <h2 className="font-display text-xl font-bold text-ink mb-3">Why “zero-knowledge”, honestly</h2>
          <div className="note note-safe mb-3">
            <strong>What this protects:</strong> a server breach, a curious operator, or leaked logs reveal only
            ciphertext. Without the #key (and the passphrase, if set) there is nothing to decrypt. Secrets are
            one-time and expire, so they don’t linger.
          </div>
          <div className="note note-warn">
            <strong>What it does not protect against:</strong> a malicious or compromised server could serve
            tampered JavaScript that captures your secret in the browser, since the page itself is delivered by
            the server. The strong mitigation is to <strong>self-host</strong> VaultStuff (it’s MIT-licensed and
            runs on your own machine) and pin the client with Subpresource Integrity. End-to-end encryption also
            can’t protect a secret after a legitimate recipient has decrypted it.
          </div>
        </section>

        <footer className="mt-12 pt-6 row-line text-center">
          <p className="text-xs text-muted">
            VaultStuff — free &amp; open source (MIT). No account, no limits, self-hostable. Part of the{" "}
            <a href="https://stuffsuite.joshstorm.com" className="text-accent no-underline" target="_blank" rel="noreferrer">
              Stuff suite
            </a>
            .
          </p>
        </footer>
      </div>
    </main>
  );
}
