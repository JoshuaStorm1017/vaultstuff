# VaultStuff

**A free, open-source Bitwarden Send / OneTimeSecret / Privnote alternative — self-hosted and truly zero-knowledge.**

Share a password, API key, recovery code, or private note as a **one-time, end-to-end-encrypted
link** that self-destructs the moment it's read. Everything is encrypted **in your browser** before
it's sent, so the server only ever holds ciphertext — **never the plaintext, never the key.** No
account, no limits, your data in a single SQLite file on your own machine.

Part of the **[Stuff suite](https://stuffsuite.joshstorm.com)** of small, self-hostable tools.

```
┌─ create (browser) ─────────┐      ┌─ server (blind courier) ─┐      ┌─ read (browser) ──────────┐
│ generate AES-GCM-256 key   │      │ stores ciphertext + IV   │      │ fetch ciphertext by id     │
│ encrypt secret locally     │ ──▶  │ + expiry/view rules      │ ──▶  │ read key from URL #fragment │
│ POST only ciphertext + IV  │      │ NEVER the key/plaintext  │      │ decrypt locally, then burn  │
└────────────────────────────┘      └──────────────────────────┘      └────────────────────────────┘
   key goes in the link's #fragment      browsers never send #            one read → server deletes it
```

---

## Why it exists

People paste passwords and keys into Slack, email, and tickets — where they live **forever**, in
plaintext, in someone else's logs. The usual alternatives each ask you to trust someone:

- **OneTimeSecret** is hosted — you must trust their server with your secret (or run their stack).
- **1Password / Bitwarden Send** are great, but gated behind **paid plans and accounts**.
- **Privnote** is ad-supported and hosted — again, trust-the-server.

**VaultStuff is self-hosted *and* zero-knowledge.** You don't even have to trust *your own* server,
because by construction it only ever receives ciphertext. The decryption key never leaves the
browser: it rides in the URL **fragment** (`/s/<id>#<key>`), and browsers do not transmit the part
after `#` in HTTP requests — so it can't land in the server, its access logs, or the database.

### How it compares

| | **VaultStuff** | OneTimeSecret (hosted) | Bitwarden / 1Password Send | Privnote |
|---|:---:|:---:|:---:|:---:|
| Price | **Free, self-host** | Free / paid tiers | Paid plan / account | Free (ads) |
| Account required | **No** | No | **Yes** | No |
| End-to-end encrypted | **Yes (browser)** | Optional passphrase | Yes | Yes |
| Zero-knowledge server | **Yes — only ciphertext** | Trust the host | Trust the host | Trust the host |
| You host it / own the data | **Yes (SQLite file)** | No | No | No |
| Burn after reading | **Yes (atomic)** | Yes | Yes | Yes |
| N-view (read up to N times) | **Yes** | No | Limited | No |
| Optional passphrase layer | **Yes (PBKDF2)** | Yes | Yes | Yes |
| Encrypted file attachment | **Yes (~5 MB)** | Paid | Yes | No |
| Early-destroy by sender | **Yes (manage token)** | Limited | Yes | No |
| "Viewed" webhook | **Yes** | No | No | No |
| Enumeration-resistant ids | **Yes** | — | — | — |
| Open source | **Yes (MIT)** | Partial | No | No |

*(Builder's note: competitor capabilities vary by plan and change over time — verify against their
current docs before quoting. The column that matters most is "zero-knowledge server": VaultStuff is
the one you don't have to trust.)*

---

## Quick start

Zero credentials, zero external services:

```bash
npm install      # install deps
npm run setup    # create the local SQLite db (prisma/dev.db) — no seed, nothing sensitive
npm run dev      # http://localhost:3111
```

Open **http://localhost:3111**, paste a secret, and hit **Create one-time link**. You'll get a
link like:

```
http://localhost:3111/s/Xm9...32chars...#Yk3...base64url-key...
```

Send it to someone (and, if you set a passphrase, send *that* through a different channel). When
they open it, the secret decrypts in their browser and is destroyed server-side.

> Deploy VaultStuff somewhere reachable and the links it generates will point at that origin
> automatically (it derives the base URL per-request, so it works behind a reverse proxy).

---

## The security model (this is the whole product)

- **All crypto happens in the browser** via the Web Crypto API (`crypto.subtle`): **AES-GCM,
  256-bit key, a random 96-bit IV** per secret.
- **On create:** the browser generates a random key, encrypts the secret, and POSTs **only the
  ciphertext + IV + non-secret metadata**. The key is placed in the URL **fragment**
  (`/s/<id>#<key>`), which browsers never send to the server.
- **On read:** the recipient's browser fetches the ciphertext by id, reads the key from
  `location.hash` (client-side only), and decrypts locally. AES-GCM's authentication tag means any
  tampering (or a wrong key/passphrase) makes decryption **fail loudly** rather than return garbage.
- **The server stores:** `id`, `ciphertext`, `iv`, expiry/view rules, KDF salt+params (if a
  passphrase is used), a manage-token **hash**, an optional webhook URL, and timestamps. It stores
  **no plaintext, no key, no passphrase** — there are no columns for them (see `prisma/schema.prisma`).
- **Burn after reading** is **atomic and race-safe**: the first successful read claims the only
  available view via a conditional `UPDATE ... WHERE views < maxViews`, and the ciphertext row is
  deleted the instant it's fully consumed. Two simultaneous reads of a one-time secret resolve to
  **exactly one winner**; the other sees "gone." (Proven in the e2e suite with an 8-way race.)
- **Optional passphrase layer:** the effective AES key is derived in-browser via
  **PBKDF2-SHA-256** over `(urlKey ‖ passphrase)` with a random salt (310k iterations). Someone who
  intercepts the *link alone* still can't decrypt without the passphrase, and the server (holding
  only the salt) can derive nothing.
- **Enumeration resistance:** ids are 24 random bytes (~192 bits) of base64url; there is no listing
  endpoint; and **"gone" and "never existed" return byte-for-byte identical responses**, so ids
  can't be probed. Create and read are rate-limited.

### Honest threat model — what it does *not* protect against

VaultStuff is end-to-end encrypted, but the page that does the encrypting is **served by the
server**. That means:

- **A malicious or compromised server operator could serve tampered JavaScript** that captures your
  secret in the browser before (or after) encryption. E2E encryption can't prevent the code-delivery
  party from cheating. **Mitigation: self-host VaultStuff** (it's MIT-licensed and runs on your own
  machine), serve it over HTTPS, and pin the client assets with **Subresource Integrity (SRI)** so a
  swapped bundle is rejected.
- **After a legitimate recipient decrypts the secret, it's in their hands** — screenshots, clipboard,
  shoulder-surfers. One-time + expiry limits exposure; it doesn't eliminate it.
- This is a single-node, self-hosted tool. The in-memory rate limiter and SQLite storage suit that
  target; a high-scale public deployment would want an edge rate limiter and a hardened host.

If those tradeoffs matter to you, **run your own instance** — that's the entire point.

---

## API / CLI (scriptable)

The create endpoint accepts a **pre-encrypted** envelope, so you can encrypt yourself and POST the
ciphertext (e.g. from a script). **You** must do the AES-GCM encryption client-side; the server
never encrypts.

### `POST /api/secret` — store a sealed secret

```jsonc
// body
{
  "ciphertext": "<base64 AES-GCM ciphertext of your payload>",  // required
  "iv": "<base64 96-bit IV>",                                   // required
  "expiry": "5m" | "1h" | "1d" | "7d",                          // required
  "maxViews": 1,                                                // optional, default 1 (burn-after-read)
  "kdfSalt": "<base64 salt>",                                   // optional (passphrase layer)
  "kdfIterations": 310000,                                      // optional (passphrase layer)
  "fileCiphertext": "<base64>",                                 // optional encrypted attachment
  "fileIv": "<base64>",                                         // optional
  "webhookUrl": "https://…"                                     // optional "viewed" ping
}
```

```jsonc
// 201 response
{
  "id": "Xm9…",                 // put in the path
  "manageToken": "…",           // shown ONCE — only its hash is stored
  "url": "/s/Xm9…",             // append "#<your-key>" to make the shareable link
  "expiresAt": "2026-…Z",
  "maxViews": 1
}
```

The **key is never part of this request** — keep it client-side and append it to the link as
`#<base64url-key>`.

### `GET /api/secret/[id]` — non-destructive metadata peek

Returns `{ exists, hasPassphrase, hasFile }` so the read page knows whether to prompt for a
passphrase. **Does not** consume a view or return ciphertext. A miss returns `404` with an identical
body whether the id is burned, expired, or never existed.

### `POST /api/secret/[id]/reveal` — the burning read

Atomically claims one view and returns the sealed envelope (`ciphertext`, `iv`, KDF params, optional
file). For a one-time secret the row is deleted as it's read; a second reveal is `404`. Decrypt the
returned envelope client-side with the key from the URL fragment.

### `DELETE /api/secret/[id]` — sender early-destroy

Destroy a secret before it's read. Present the raw manage token as `Authorization: Bearer <token>`,
`?token=…`, or JSON `{ "token": "…" }`. Always returns `{ destroyed: boolean }` (the same shape
whether or not the id existed), so it can't be used to probe ids.

### The "viewed" webhook

If you supplied `webhookUrl`, VaultStuff POSTs this when the secret is read (best-effort, no secret
material):

```json
{ "event": "secret.viewed", "id": "Xm9…", "viewsRemaining": 0, "at": "2026-…Z" }
```

---

## How it's built

- **Next.js (App Router) + TypeScript + Tailwind + Prisma + SQLite.** Port **3111**.
- `src/lib/crypto.ts` — isomorphic Web Crypto primitives (the same `crypto.subtle` calls run in the
  browser, the unit tests, and the e2e harness — no mocks).
- `src/lib/payload.ts` — the app payload format (note JSON + encrypted file; the filename/MIME are
  themselves encrypted).
- `src/lib/secrets.ts` — the server's blind-courier logic, including the atomic, race-safe
  `consumeSecret`.
- `src/app/api/secret/…` — the create / peek / reveal / destroy routes.
- No telemetry. Fonts are self-hosted at build time (no runtime calls out).

---

## Verifying it yourself (the crypto is proven, not just claimed)

```bash
npm run build     # clean production build (stop the dev server first)
npm test          # crypto unit tests (Node webcrypto): round-trip, tamper detection,
                  # passphrase right/wrong, key-alone-fails, key/IV sizes  → 19 tests

# in one terminal:
npm run dev
# in another:
npm run e2e       # drives the LIVE server simulating the browser; asserts zero-knowledge by
                  # querying SQLite directly (stored row = ciphertext, never plaintext/key),
                  # then burn-after-read, an 8-way concurrent read race (exactly one wins),
                  # N-view, expiry purge, passphrase, manage-token destroy, the view webhook,
                  # and enumeration resistance  → 44 checks
```

The e2e harness opens the SQLite database and reads the stored row to **prove** the server holds
only ciphertext — the central claim of the product.

---

## Out of scope (possible future work)

Accounts / teams, audit logs beyond `viewedAt`, very large streamed file uploads, mobile apps, and
server-side end-to-end encryption (impossible by design — the server must never hold the key).

---

## License

MIT © 2026 Josh Storm. See [LICENSE](./LICENSE).
