"use client";
import { useRef, useState } from "react";
import { sealSecret } from "@/lib/payload";
import { EXPIRY_OPTIONS, MAX_FILE_BYTES_PLAINTEXT } from "@/lib/limits";
import QRCode from "qrcode";

type CreatedLink = {
  url: string; // full /s/[id]#key
  manageToken: string;
  manageUrl: string; // convenience: where to DELETE
  expiresAt: string;
  maxViews: number;
};

function bytesLabel(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export default function CreateSecret() {
  const [text, setText] = useState("");
  const [expiry, setExpiry] = useState<string>("1d");
  const [burnAfterRead, setBurnAfterRead] = useState(true);
  const [maxViews, setMaxViews] = useState(1);
  const [usePassphrase, setUsePassphrase] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [webhookOn, setWebhookOn] = useState(false);
  const [webhookUrl, setWebhookUrl] = useState("");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<CreatedLink | null>(null);
  const [qr, setQr] = useState<string | null>(null);
  const [copied, setCopied] = useState<"" | "link" | "manage">("");
  const fileInput = useRef<HTMLInputElement>(null);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!text.trim() && !file) {
      setError("Type a secret or attach a file.");
      return;
    }
    if (usePassphrase && !passphrase) {
      setError("Enter a passphrase, or turn the passphrase option off.");
      return;
    }
    if (file && file.size > MAX_FILE_BYTES_PLAINTEXT) {
      setError(`Attachment is ${bytesLabel(file.size)} — the cap is ${bytesLabel(MAX_FILE_BYTES_PLAINTEXT)}.`);
      return;
    }

    setBusy(true);
    try {
      // 1) Read the file bytes (if any) in the browser.
      let fileArg: { bytes: Uint8Array; name: string; type: string } | undefined;
      if (file) {
        const buf = new Uint8Array(await file.arrayBuffer());
        fileArg = { bytes: buf, name: file.name, type: file.type || "application/octet-stream" };
      }

      // 2) Encrypt EVERYTHING in-browser. The key never leaves this function
      //    except into the URL fragment we build below.
      const sealed = await sealSecret({
        text,
        file: fileArg,
        passphrase: usePassphrase ? passphrase : undefined,
      });

      // 3) POST only the ciphertext + IV + non-secret metadata. No key, ever.
      const res = await fetch("/api/secret", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ciphertext: sealed.ciphertext,
          iv: sealed.iv,
          expiry,
          maxViews: burnAfterRead ? 1 : maxViews,
          kdfSalt: sealed.kdfSalt ?? null,
          kdfIterations: sealed.kdfIterations ?? null,
          fileCiphertext: sealed.fileCiphertext ?? null,
          fileIv: sealed.fileIv ?? null,
          webhookUrl: webhookOn && webhookUrl.trim() ? webhookUrl.trim() : null,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Could not create the secret.");
        setBusy(false);
        return;
      }

      // 4) Build the self-destructing link: id in the path, KEY IN THE FRAGMENT.
      //    The text after # is never sent to the server by the browser.
      const origin = window.location.origin;
      const fullUrl = `${origin}${data.url}#${sealed.keyB64Url}`;
      const manageUrl = `${origin}/api/secret/${data.id}`;

      setCreated({
        url: fullUrl,
        manageToken: data.manageToken,
        manageUrl,
        expiresAt: data.expiresAt,
        maxViews: data.maxViews,
      });

      try {
        setQr(await QRCode.toDataURL(fullUrl, { margin: 1, width: 220 }));
      } catch {
        setQr(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Encryption failed in your browser.");
    } finally {
      setBusy(false);
    }
  }

  async function copy(value: string, which: "link" | "manage") {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(which);
      setTimeout(() => setCopied(""), 1500);
    } catch {
      /* clipboard may be blocked; the field is selectable as a fallback */
    }
  }

  function reset() {
    setCreated(null);
    setQr(null);
    setText("");
    setPassphrase("");
    setUsePassphrase(false);
    setFile(null);
    setWebhookOn(false);
    setWebhookUrl("");
    setBurnAfterRead(true);
    setMaxViews(1);
    if (fileInput.current) fileInput.current.value = "";
  }

  // ——— Success view: the link + manage token ———
  if (created) {
    const expires = new Date(created.expiresAt);
    return (
      <div className="card p-6 sm:p-7 anim-rise">
        <div className="flex items-center gap-2 mb-1">
          <span className="chip chip-safe">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <path d="M20 6L9 17l-5-5" />
            </svg>
            sealed
          </span>
          <h2 className="font-display text-xl font-bold text-ink">Your one-time link is ready</h2>
        </div>
        <p className="text-sm text-muted mb-4">
          The decryption key lives after the <span className="mono text-ink">#</span> — it never reached our
          server. Share this link carefully; <strong className="text-ink">we can’t recover it</strong> and it
          self-destructs {created.maxViews === 1 ? "after one view" : `after ${created.maxViews} views`}.
        </p>

        <label className="label">The self-destructing link</label>
        <div className="flex gap-2 mb-3">
          <input readOnly value={created.url} className="field field-mono" onFocus={(e) => e.target.select()} />
          <button className="btn btn-accent" onClick={() => copy(created.url, "link")}>
            {copied === "link" ? "Copied!" : "Copy"}
          </button>
        </div>

        {qr && (
          <div className="flex items-center gap-4 mb-4 note">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src={qr} alt="QR code for the link" width={96} height={96} className="rounded-lg bg-white p-1" />
            <p className="text-sm text-muted">
              Scan to open on a phone. The QR encodes the whole link, key included — treat it like the link.
            </p>
          </div>
        )}

        <div className="note note-warn mb-4">
          <strong>Sender’s destroy token (shown once).</strong> Keep it if you want to burn the secret early.
          <div className="flex gap-2 mt-2">
            <input
              readOnly
              value={created.manageToken}
              className="field field-mono"
              onFocus={(e) => e.target.select()}
            />
            <button className="btn btn-ghost" onClick={() => copy(created.manageToken, "manage")}>
              {copied === "manage" ? "Copied!" : "Copy"}
            </button>
          </div>
          <p className="mt-2 mono text-[0.7rem] opacity-90 break-all">
            Destroy: DELETE {created.manageUrl} — Authorization: Bearer &lt;token&gt;
          </p>
        </div>

        <div className="flex items-center justify-between flex-wrap gap-2">
          <span className="microtype">expires {expires.toLocaleString()}</span>
          <button className="btn btn-ghost" onClick={reset}>
            Create another
          </button>
        </div>
      </div>
    );
  }

  // ——— Create form ———
  return (
    <form onSubmit={onSubmit} className="card p-6 sm:p-7 anim-rise">
      <label className="label" htmlFor="secret">
        The secret
      </label>
      <textarea
        id="secret"
        className="field"
        placeholder="Paste a password, API key, recovery code, or a private note…"
        value={text}
        onChange={(e) => setText(e.target.value)}
        spellCheck={false}
        autoComplete="off"
      />
      <p className="text-xs text-muted mt-1.5 mb-5">
        Encrypted in your browser before it’s sent. Our server only ever stores ciphertext.
      </p>

      {/* Expiry */}
      <label className="label">Expires after</label>
      <div className="seg mb-5">
        {EXPIRY_OPTIONS.map((o) => (
          <button
            type="button"
            key={o.key}
            data-active={expiry === o.key}
            onClick={() => setExpiry(o.key)}
          >
            {o.label}
          </button>
        ))}
      </div>

      {/* Burn after read / N views */}
      <div className="flex items-center justify-between row-line pb-4 mb-4">
        <div>
          <div className="text-sm font-semibold text-ink">Burn after reading</div>
          <div className="text-xs text-muted">Destroy the moment it’s opened once (recommended).</div>
        </div>
        <button
          type="button"
          className="switch"
          data-on={burnAfterRead}
          aria-pressed={burnAfterRead}
          onClick={() => setBurnAfterRead((v) => !v)}
        />
      </div>
      {!burnAfterRead && (
        <div className="mb-4 anim-rise">
          <label className="label" htmlFor="views">
            Allow up to N views
          </label>
          <input
            id="views"
            type="number"
            min={1}
            max={100}
            value={maxViews}
            onChange={(e) => setMaxViews(Math.max(1, Math.min(100, Number(e.target.value) || 1)))}
            className="field"
            style={{ maxWidth: "8rem" }}
          />
        </div>
      )}

      {/* Passphrase */}
      <div className="flex items-center justify-between row-line pb-4 mb-4">
        <div>
          <div className="text-sm font-semibold text-ink">Add a passphrase</div>
          <div className="text-xs text-muted">A second secret, mixed into the key. Send it separately.</div>
        </div>
        <button
          type="button"
          className="switch"
          data-on={usePassphrase}
          aria-pressed={usePassphrase}
          onClick={() => setUsePassphrase((v) => !v)}
        />
      </div>
      {usePassphrase && (
        <div className="mb-4 anim-rise">
          <input
            type="password"
            className="field"
            placeholder="Passphrase (required to decrypt)"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            autoComplete="new-password"
          />
        </div>
      )}

      {/* File attachment */}
      <div className="row-line pb-4 mb-4">
        <label className="label">Attach a file (optional)</label>
        <input
          ref={fileInput}
          type="file"
          className="field"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
        />
        <p className="text-xs text-muted mt-1.5">
          Encrypted in your browser too. Cap {bytesLabel(MAX_FILE_BYTES_PLAINTEXT)}.
          {file && (
            <span className="text-ink"> Selected: {file.name} ({bytesLabel(file.size)}).</span>
          )}
        </p>
      </div>

      {/* Webhook */}
      <div className="flex items-center justify-between row-line pb-4 mb-5">
        <div>
          <div className="text-sm font-semibold text-ink">Notify me when it’s viewed</div>
          <div className="text-xs text-muted">POST a “viewed” ping to a webhook URL (no secret data).</div>
        </div>
        <button
          type="button"
          className="switch"
          data-on={webhookOn}
          aria-pressed={webhookOn}
          onClick={() => setWebhookOn((v) => !v)}
        />
      </div>
      {webhookOn && (
        <div className="mb-5 anim-rise">
          <input
            type="url"
            className="field field-mono"
            placeholder="https://example.com/webhooks/vault"
            value={webhookUrl}
            onChange={(e) => setWebhookUrl(e.target.value)}
          />
        </div>
      )}

      {error && <div className="note note-warn mb-4">{error}</div>}

      <button type="submit" className="btn btn-accent w-full" disabled={busy}>
        {busy ? (
          <>
            <svg className="anim-seal" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="5" y="11" width="14" height="10" rx="2" />
              <path d="M8 11V8a4 4 0 0 1 8 0v3" />
            </svg>
            Encrypting in your browser…
          </>
        ) : (
          <>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="5" y="11" width="14" height="10" rx="2" />
              <path d="M8 11V8a4 4 0 0 1 8 0v3" />
            </svg>
            Create one-time link
          </>
        )}
      </button>
    </form>
  );
}
