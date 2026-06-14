"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { openSecret } from "@/lib/payload";
import { VaultMark } from "./AppHeader";

type Phase = "loading" | "gone" | "passphrase" | "confirm" | "revealing" | "revealed" | "error";

type Meta = { hasPassphrase: boolean; hasFile: boolean };

export default function RevealSecret({ id }: { id: string }) {
  const [phase, setPhase] = useState<Phase>("loading");
  const [meta, setMeta] = useState<Meta | null>(null);
  const [keyB64Url, setKeyB64Url] = useState<string>("");
  const [passphrase, setPassphrase] = useState("");
  const [error, setError] = useState<string | null>(null);

  const [text, setText] = useState("");
  const [file, setFile] = useState<{ url: string; name: string; type: string; size: number } | null>(null);
  const [viewsRemaining, setViewsRemaining] = useState<number | null>(null);
  const [copied, setCopied] = useState(false);
  const fileUrlRef = useRef<string | null>(null);

  // On mount: read the key from the URL fragment (client-only) and peek metadata.
  useEffect(() => {
    const key = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : "";
    setKeyB64Url(key);

    let cancelled = false;
    (async () => {
      try {
        const res = await fetch(`/api/secret/${id}`, { method: "GET" });
        if (cancelled) return;
        if (!res.ok) {
          setPhase("gone");
          return;
        }
        const data = (await res.json()) as Meta;
        setMeta(data);
        if (!key) {
          // No key in the link → we literally cannot decrypt. Tell the user.
          setError("This link is missing its decryption key (the part after #). Ask the sender to re-share the full link.");
          setPhase("error");
          return;
        }
        // Require an explicit click to reveal so a link-preview bot or an
        // accidental open doesn't burn the secret.
        setPhase(data.hasPassphrase ? "passphrase" : "confirm");
      } catch {
        if (!cancelled) setPhase("gone");
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [id]);

  // Clean up any object URL we created for a file download.
  useEffect(() => {
    return () => {
      if (fileUrlRef.current) URL.revokeObjectURL(fileUrlRef.current);
    };
  }, []);

  const reveal = useCallback(async () => {
    setError(null);
    if (meta?.hasPassphrase && !passphrase) {
      setError("Enter the passphrase the sender gave you.");
      return;
    }
    setPhase("revealing");
    try {
      // The BURNING read. This consumes a view server-side (atomic).
      const res = await fetch(`/api/secret/${id}/reveal`, { method: "POST" });
      if (!res.ok) {
        // Gone between the peek and now (someone else read it, or it expired).
        setPhase("gone");
        return;
      }
      const env = await res.json();

      // Decrypt locally. A wrong passphrase / tamper throws here.
      let opened;
      try {
        opened = await openSecret({
          ciphertext: env.ciphertext,
          iv: env.iv,
          keyB64Url,
          passphrase: meta?.hasPassphrase ? passphrase : undefined,
          kdfSalt: env.kdfSalt,
          kdfIterations: env.kdfIterations,
          fileCiphertext: env.fileCiphertext,
          fileIv: env.fileIv,
        });
      } catch {
        // The secret was already burned by this successful fetch — it's gone now.
        // Distinguish a wrong passphrase (recoverable only by re-sharing) from
        // corruption, but either way the ciphertext is consumed.
        setError(
          meta?.hasPassphrase
            ? "Could not decrypt — the passphrase is likely wrong. This one-time secret has now been consumed, so the sender will need to send a new one."
            : "Could not decrypt this secret (the key may be wrong or the data was tampered with). It has now been consumed."
        );
        setPhase("error");
        return;
      }

      setText(opened.text);
      setViewsRemaining(typeof env.viewsRemaining === "number" ? env.viewsRemaining : 0);

      if (opened.file) {
        const blob = new Blob([new Uint8Array(opened.file.bytes)], {
          type: opened.file.type || "application/octet-stream",
        });
        const url = URL.createObjectURL(blob);
        fileUrlRef.current = url;
        setFile({ url, name: opened.file.name, type: opened.file.type, size: opened.file.bytes.length });
      }

      // Wipe the key from the address bar so a shoulder-surfer / history doesn't
      // keep it around after the secret is already burned.
      try {
        history.replaceState(null, "", window.location.pathname);
      } catch {
        /* ignore */
      }

      setPhase("revealed");
    } catch {
      setPhase("gone");
    }
  }, [id, keyB64Url, meta, passphrase]);

  async function copyText() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* selectable fallback */
    }
  }

  function bytesLabel(n: number): string {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(2)} MB`;
  }

  // ——— Render per phase ———

  if (phase === "loading") {
    return (
      <div className="card p-7 text-center">
        <div className="anim-seal inline-flex mb-3">
          <VaultMark size={30} />
        </div>
        <p className="text-muted text-sm">Checking this link…</p>
      </div>
    );
  }

  if (phase === "gone") {
    // Indistinguishable whether it was burned, expired, or never existed.
    return (
      <div className="card p-7 text-center anim-rise">
        <div className="inline-flex mb-3 opacity-60">
          <VaultMark size={30} />
        </div>
        <h1 className="font-display text-2xl font-bold text-ink mb-1.5">This secret is gone</h1>
        <p className="text-muted max-w-[40ch] mx-auto leading-relaxed text-sm">
          It may have already been viewed, expired, or never existed. One-time secrets can’t be recovered — ask
          the sender to create a new one.
        </p>
        <Link href="/" className="btn btn-accent mt-5">
          Send your own secret
        </Link>
      </div>
    );
  }

  if (phase === "error") {
    return (
      <div className="card p-7 text-center anim-rise">
        <div className="inline-flex mb-3 opacity-70">
          <VaultMark size={30} />
        </div>
        <h1 className="font-display text-xl font-bold text-ink mb-1.5">Couldn’t open this secret</h1>
        <p className="text-muted max-w-[44ch] mx-auto leading-relaxed text-sm">{error}</p>
        <Link href="/" className="btn btn-ghost mt-5">
          Go to VaultStuff
        </Link>
      </div>
    );
  }

  if (phase === "passphrase" || phase === "confirm" || phase === "revealing") {
    const busy = phase === "revealing";
    return (
      <div className="card p-6 sm:p-7 anim-rise">
        <div className="flex items-center gap-2.5 mb-2">
          <VaultMark size={26} />
          <h1 className="font-display text-xl font-bold text-ink">A one-time secret is waiting</h1>
        </div>
        <p className="text-sm text-muted mb-5">
          Opening it <strong className="text-ink">destroys it</strong>. Make sure you’re ready to read or copy it
          now — you won’t get a second chance.
        </p>

        {phase === "passphrase" && (
          <div className="mb-4">
            <label className="label" htmlFor="pp">
              Passphrase
            </label>
            <input
              id="pp"
              type="password"
              className="field"
              placeholder="The passphrase the sender shared separately"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && reveal()}
              autoComplete="off"
              autoFocus
            />
          </div>
        )}

        {meta?.hasFile && (
          <div className="note note-accent mb-4 text-sm">This secret includes an encrypted file attachment.</div>
        )}
        {error && <div className="note note-warn mb-4">{error}</div>}

        <button className="btn btn-accent w-full" onClick={reveal} disabled={busy}>
          {busy ? (
            <>
              <span className="anim-seal inline-flex">
                <VaultMark size={16} />
              </span>
              Decrypting in your browser…
            </>
          ) : (
            "Reveal & destroy"
          )}
        </button>
      </div>
    );
  }

  // revealed
  return (
    <div className="card p-6 sm:p-7 anim-rise">
      <div className="note note-safe mb-4 flex items-start gap-2">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" className="shrink-0 mt-0.5">
          <path d="M20 6L9 17l-5-5" />
        </svg>
        <div>
          <strong>Decrypted in your browser.</strong>{" "}
          {viewsRemaining && viewsRemaining > 0
            ? `This secret has ${viewsRemaining} view${viewsRemaining === 1 ? "" : "s"} left.`
            : "This was a one-time secret — it’s now destroyed and can’t be opened again."}
        </div>
      </div>

      {text && (
        <>
          <div className="flex items-center justify-between mb-2">
            <label className="label mb-0">The secret</label>
            <button className="btn btn-ghost btn-sm" onClick={copyText}>
              {copied ? "Copied!" : "Copy"}
            </button>
          </div>
          <div className="secret-box mb-4 select-all">{text}</div>
        </>
      )}

      {file && (
        <div className="note mb-4 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-sm font-semibold text-ink truncate">{file.name}</div>
            <div className="text-xs text-muted">
              {file.type || "file"} · {bytesLabel(file.size)} · decrypted locally
            </div>
          </div>
          <a className="btn btn-accent btn-sm shrink-0" href={file.url} download={file.name}>
            Download
          </a>
        </div>
      )}

      <div className="text-center pt-2">
        <Link href="/" className="text-sm text-accent no-underline">
          Send your own one-time secret →
        </Link>
      </div>
    </div>
  );
}
