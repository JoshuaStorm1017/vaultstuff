# VaultStuff — Spec

**A free, open-source Bitwarden Send / OneTimeSecret / Privnote alternative.** Share a password,
API key, or note as a **one-time, end-to-end-encrypted link** that self-destructs after it's read.
**Zero-knowledge: the server never sees the plaintext or the key.** Self-hosted, no account, no
limits. Part of Josh Storm's "Stuff" suite (live at stuffsuite.joshstorm.com). PUBLIC after QA.

## Why it exists (the pain we kill)
People paste passwords/keys into Slack and email where they live forever. The paid/limited options:
OneTimeSecret (hosted, you must trust their server), 1Password/Bitwarden **Send** (behind paid
plans / accounts), Privnote (ads, hosted-trust). VaultStuff is **self-hosted AND zero-knowledge** —
you don't even have to trust *your own* server, because it only ever holds ciphertext. (Builder:
validate the comparison in the README.)

## The security model (THIS is the product — get it exactly right)
- **All encryption/decryption happens in the browser** via the Web Crypto API (`crypto.subtle`),
  AES-GCM 256-bit, random 96-bit IV per secret.
- On create: generate a random key **in the browser** → encrypt the secret → POST **only the
  ciphertext + IV + metadata** to the server. The **key is NEVER sent**; it is placed in the URL
  **fragment**: `/s/[id]#<base64url-key>`. Browsers do not transmit the fragment in HTTP requests,
  so the server (and its logs) never receive it.
- On read: the recipient's browser fetches the ciphertext by id, reads the key from
  `location.hash` (client-side only), decrypts locally. GCM auth tag → tamper detection.
- The server stores: `id`, `ciphertext`, `iv`, expiry/view metadata, `createdAt`, optional
  `viewedAt`. **It must NEVER store or log plaintext, the key, or the fragment.** Prove this.
- **Optional passphrase layer:** when set, the final key = HKDF/PBKDF2 combine of (URL key +
  user passphrase). So even someone with the link can't decrypt without the passphrase (send link
  and passphrase via separate channels). Server stores only a KDF salt + params, never the passphrase.

## Stack (suite house style — match siblings ~/Projects/countstuff, feedbackstuff)
Next.js (App Router) + TypeScript + Tailwind + Prisma + SQLite. Zero credentials:
`npm install && npm run setup && npm run dev`. Port **3111**. Committed `scripts/e2e.mjs`,
`.claude/launch.json`, no telemetry, MIT LICENSE (Copyright (c) 2026 Josh Storm), polished README.

## Core (must-ship)
- **Create page (`/`)** — textarea for the secret; options: expiry (5 min / 1 hr / 1 day / 7 days),
  **burn after first read** (default on) OR allow up to N views, optional passphrase, optional
  small **file attachment** (encrypted client-side, cap ~5 MB, configurable). Hit create → server
  returns an id → page shows the full self-destructing link `/s/[id]#<key>` with copy button + QR
  and a clear "the key is in the link after #, share it carefully; we can't recover it" note.
- **Read page (`/s/[id]`)** — fetch ciphertext; if passphrase-protected, prompt for it; decrypt in
  browser; show the secret with a copy button and a prominent "this was a one-time secret — it's
  now destroyed" banner. If already viewed/expired/destroyed → a clean "gone" page (indistinguish-
  able whether it ever existed, to avoid id-enumeration leaks).
- **Burn-after-read** — on first successful *retrieval of the ciphertext*, the server atomically
  marks consumed and **deletes the ciphertext row** (or after N views). Race-safe: two simultaneous
  reads → exactly one gets it. (This is make-or-break — test the race.)
- **Expiry purge** — a sweep (on access + a periodic tick) removes expired secrets; expired reads
  show "gone."
- **Sender management** — on create, also return a one-time **manage token** so the sender can
  **destroy the secret early** (`/api/secret/[id]` DELETE with token). Optional **view webhook**:
  fire a POST to a sender-supplied URL when the secret is viewed (so they know it landed).
- Seed nothing sensitive; ship a friendly "how it works / why zero-knowledge" explainer section.

## Above and beyond (build these)
- **Provable zero-knowledge** — assert in tests that the POST body and the stored DB row contain
  only ciphertext (no substring of the plaintext or key), and that nothing logs the fragment.
- **File attachments** (encrypted client-side, streamed/chunked if needed within the cap).
- **N-view secrets** (not just one-time) + **manual early-destroy** token.
- **View webhook** notification.
- **No account, unlimited, self-hosted, no size meter** beyond the cap — say it loudly.
- **Enumeration-resistant**: large random ids; "gone" and "never existed" look identical; no listing
  endpoint; rate-limit create + read.
- **CLI/API**: `POST /api/secret` accepting pre-encrypted ciphertext for scripting (docs in README).
- A crisp, trustworthy UI with a short, honest threat-model note (what it does and does NOT protect
  against — e.g. a malicious server operator swapping the JS; recommend self-hosting + SRI).

## Out of scope (note as future)
Accounts/teams, audit logs beyond viewedAt, large-file streaming, mobile apps, server-side E2E
(impossible by design). Note in README.

## Acceptance (verify honestly; the crypto MUST be exercised, not just claimed)
1. `npm run build` clean; zero-cred setup from wiped state.
2. **Unit tests for the crypto** (Node `webcrypto`, the same primitives the browser uses): AES-GCM
   encrypt→decrypt round-trip; **tamper detection** (flip a ciphertext byte → decryption throws);
   passphrase derivation (right passphrase decrypts, wrong fails); key/IV sizes correct.
3. **`scripts/e2e.mjs`** against a live server, simulating the browser with Node webcrypto:
   create (encrypt locally, POST ciphertext) → **assert the server's stored row contains the
   ciphertext and NOT the plaintext or key** (query SQLite directly) → retrieve once and decrypt
   successfully → **retrieve again → gone (row deleted)** → a **concurrent double-read race →
   exactly one succeeds** → expiry → passphrase path (wrong passphrase fails, right succeeds) →
   manage-token early destroy → view webhook fires (spin a local receiver). Report pass/fail counts.
4. Browser-QA the create + read flow if a preview is available (the fragment-key round-trip is the
   thing to see); be explicit that the in-browser crypto round-trip is the human-QA item if not.
5. README: "free Bitwarden Send / OneTimeSecret alternative," the zero-knowledge explainer + honest
   threat model, comparison table, run/admin/API docs. MIT LICENSE. `git init` + commit locally as
   JoshuaStorm1017. **NO remote, NO push** — Josh's assistant QAs, publishes to GitHub, and deploys.

> FRESH build (empty dir). The cryptography is the whole point — implement it correctly and PROVE it.
