import type { Secret } from "@prisma/client";
import { prisma } from "./db";
import { newSecretId, newManageToken, hashManageToken } from "./ids";
import {
  MAX_CIPHERTEXT_B64_CHARS,
  MAX_NOTE_CIPHERTEXT_B64_CHARS,
  MAX_VIEWS_LIMIT,
  expiryMsForKey,
} from "./limits";

/**
 * The secret domain — the server's entire job. It is a BLIND COURIER: it stores
 * the sealed envelope (ciphertext + IV + KDF params) and the destruction rules,
 * and it never holds the means to open anything. No plaintext, no key, ever.
 *
 * Two things here are load-bearing for the security model:
 *  1. `consumeSecret` is ATOMIC and RACE-SAFE — two simultaneous reads of a
 *     one-time secret resolve to exactly one winner (the other sees "gone"),
 *     and the row is deleted the instant it's fully consumed.
 *  2. "gone" is indistinguishable from "never existed": every miss path returns
 *     the same `null`, so ids can't be probed.
 */

export class SecretError extends Error {
  status: number;
  field?: string;
  constructor(message: string, status = 400, field?: string) {
    super(message);
    this.name = "SecretError";
    this.status = status;
    this.field = field;
  }
}

export type CreateSecretInput = {
  /** base64 AES-GCM ciphertext of the note payload (NEVER plaintext). */
  ciphertext: string;
  /** base64 96-bit IV for the note. */
  iv: string;
  /** expiry option key: "5m" | "1h" | "1d" | "7d". */
  expiry: string;
  /** max successful reads before destruction. 1 = burn-after-read (default). */
  maxViews?: number;
  /** passphrase layer: base64 KDF salt + iteration count, if the sender set one. */
  kdfSalt?: string | null;
  kdfIterations?: number | null;
  /** optional encrypted attachment (base64 ciphertext + IV). */
  fileCiphertext?: string | null;
  fileIv?: string | null;
  /** optional sender webhook to ping on view. */
  webhookUrl?: string | null;
};

export type CreatedSecret = {
  id: string;
  manageToken: string; // returned ONCE; only its hash is stored
  expiresAt: Date;
  maxViews: number;
};

/** The non-secret metadata a recipient's browser needs to attempt decryption. */
export type SecretEnvelope = {
  id: string;
  ciphertext: string;
  iv: string;
  hasPassphrase: boolean;
  kdfSalt: string | null;
  kdfIterations: number | null;
  fileCiphertext: string | null;
  fileIv: string | null;
  viewsRemaining: number;
};

function isBase64ish(s: unknown): s is string {
  return typeof s === "string" && s.length > 0 && /^[A-Za-z0-9+/=_-]+$/.test(s);
}

function validateWebhookUrl(url: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new SecretError("Webhook URL is not a valid URL.", 400, "webhookUrl");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new SecretError("Webhook URL must be http or https.", 400, "webhookUrl");
  }
  return u.toString();
}

/**
 * Create a secret from a PRE-ENCRYPTED envelope. The server validates shape and
 * size only; it cannot (and must not) inspect the contents. Returns the id and a
 * one-time manage token.
 */
export async function createSecret(input: CreateSecretInput): Promise<CreatedSecret> {
  if (!isBase64ish(input.ciphertext)) {
    throw new SecretError("Missing or malformed ciphertext.", 400, "ciphertext");
  }
  if (input.ciphertext.length > MAX_NOTE_CIPHERTEXT_B64_CHARS) {
    throw new SecretError("Secret is too large.", 413, "ciphertext");
  }
  if (!isBase64ish(input.iv)) {
    throw new SecretError("Missing or malformed IV.", 400, "iv");
  }

  const ms = expiryMsForKey(input.expiry);
  if (ms == null) {
    throw new SecretError("Invalid expiry.", 400, "expiry");
  }

  let maxViews = input.maxViews ?? 1;
  if (!Number.isInteger(maxViews) || maxViews < 1 || maxViews > MAX_VIEWS_LIMIT) {
    throw new SecretError(`Views must be an integer between 1 and ${MAX_VIEWS_LIMIT}.`, 400, "maxViews");
  }

  // Passphrase layer: salt + iterations travel together or not at all.
  const hasPassphrase = Boolean(input.kdfSalt);
  if (hasPassphrase) {
    if (!isBase64ish(input.kdfSalt)) {
      throw new SecretError("Malformed KDF salt.", 400, "kdfSalt");
    }
    if (!Number.isInteger(input.kdfIterations) || (input.kdfIterations as number) < 1) {
      throw new SecretError("Malformed KDF iterations.", 400, "kdfIterations");
    }
  }

  // Optional attachment: ciphertext + IV travel together or not at all.
  const hasFile = Boolean(input.fileCiphertext);
  if (hasFile) {
    if (!isBase64ish(input.fileCiphertext)) {
      throw new SecretError("Malformed file ciphertext.", 400, "fileCiphertext");
    }
    if ((input.fileCiphertext as string).length > MAX_CIPHERTEXT_B64_CHARS) {
      throw new SecretError("Attachment is too large.", 413, "fileCiphertext");
    }
    if (!isBase64ish(input.fileIv)) {
      throw new SecretError("Missing file IV.", 400, "fileIv");
    }
  }

  const webhookUrl = input.webhookUrl ? validateWebhookUrl(input.webhookUrl) : null;

  const manageToken = newManageToken();
  const expiresAt = new Date(Date.now() + ms);

  // Retry on the astronomically-unlikely id collision.
  for (let attempt = 0; attempt < 5; attempt++) {
    const id = newSecretId();
    try {
      await prisma.secret.create({
        data: {
          id,
          ciphertext: input.ciphertext,
          iv: input.iv,
          hasPassphrase,
          kdfSalt: hasPassphrase ? input.kdfSalt! : null,
          kdfIterations: hasPassphrase ? input.kdfIterations! : null,
          fileCiphertext: hasFile ? input.fileCiphertext! : null,
          fileIv: hasFile ? input.fileIv! : null,
          fileSize: hasFile ? (input.fileCiphertext as string).length : null,
          maxViews,
          views: 0,
          expiresAt,
          manageTokenHash: hashManageToken(manageToken),
          webhookUrl,
        },
      });
      return { id, manageToken, expiresAt, maxViews };
    } catch (e: unknown) {
      // Prisma P2002 = unique constraint (id collision). Retry with a new id.
      if (e && typeof e === "object" && "code" in e && (e as { code?: string }).code === "P2002") {
        continue;
      }
      throw e;
    }
  }
  throw new SecretError("Could not allocate a secret id; please retry.", 500);
}

/**
 * The result of attempting to consume (read + burn) a secret.
 * `secret` is the envelope to hand to the browser; `webhookUrl`/`fullyConsumed`
 * let the caller fire the view webhook and know whether the row was deleted.
 */
export type ConsumeResult = {
  secret: SecretEnvelope;
  webhookUrl: string | null;
  fullyConsumed: boolean;
};

/**
 * Atomically claim ONE view of a secret and return its envelope, or `null` if it
 * is gone / expired / never existed (all indistinguishable).
 *
 * Race-safety (the make-or-break property):
 *  - We read the row to learn its `maxViews`, then issue a CONDITIONAL
 *    `updateMany` that increments `views` ONLY WHERE `views < maxViews` AND the
 *    id still matches. SQLite serializes writes, so under N concurrent readers
 *    this UPDATE succeeds (count === 1) for exactly the readers that find a
 *    remaining view, and returns count === 0 for the losers. The winner(s) get
 *    the envelope; everyone else gets `null`.
 *  - The row is DELETED the moment it becomes fully consumed (views ==
 *    maxViews), so a one-time secret's ciphertext does not linger.
 *
 * We must read the ciphertext *before* deleting, but we only ever hand it back
 * to a reader that won the atomic claim — so the ciphertext is delivered at most
 * `maxViews` times, never more.
 */
export async function consumeSecret(id: string): Promise<ConsumeResult | null> {
  const now = new Date();

  // Snapshot the row. If it's missing or already expired, it's "gone".
  const row = await prisma.secret.findUnique({ where: { id } });
  if (!row) return null;
  if (row.expiresAt <= now) {
    // Lazily purge the expired row (and treat as gone).
    await prisma.secret.deleteMany({ where: { id, expiresAt: { lte: now } } });
    return null;
  }

  // Atomic, conditional claim: bump views only if a view remains AND not expired.
  // The WHERE clause is the entire concurrency guard — `updateMany` returns the
  // number of rows it actually changed, which is our race winner signal.
  const claim = await prisma.secret.updateMany({
    where: { id, views: { lt: row.maxViews }, expiresAt: { gt: now } },
    data: { views: { increment: 1 }, viewedAt: row.viewedAt ?? now },
  });

  if (claim.count !== 1) {
    // Someone else took the last view between our read and our update (or it
    // expired). We did not win — indistinguishable "gone".
    return null;
  }

  // We won a view. Re-read to get the now-incremented count + the envelope.
  const claimed = await prisma.secret.findUnique({ where: { id } });
  // Defensive: if it vanished (a concurrent winner deleted it), reconstruct from
  // our snapshot — we still hold the ciphertext we read, and we DID win a view.
  const envelopeRow: Secret = claimed ?? { ...row, views: row.views + 1, viewedAt: row.viewedAt ?? now };

  const fullyConsumed = envelopeRow.views >= envelopeRow.maxViews;
  if (fullyConsumed) {
    // Destroy the ciphertext now that it's fully consumed. Safe to call even if
    // a concurrent winner already deleted it (deleteMany is idempotent).
    await prisma.secret.deleteMany({ where: { id } });
  }

  const viewsRemaining = Math.max(0, envelopeRow.maxViews - envelopeRow.views);

  return {
    secret: {
      id: envelopeRow.id,
      ciphertext: envelopeRow.ciphertext,
      iv: envelopeRow.iv,
      hasPassphrase: envelopeRow.hasPassphrase,
      kdfSalt: envelopeRow.kdfSalt,
      kdfIterations: envelopeRow.kdfIterations,
      fileCiphertext: envelopeRow.fileCiphertext,
      fileIv: envelopeRow.fileIv,
      viewsRemaining,
    },
    webhookUrl: envelopeRow.webhookUrl,
    fullyConsumed,
  };
}

/**
 * Non-destructive metadata peek for the read page's FIRST render: does this id
 * resolve to something still claimable, and is it passphrase-protected? This
 * does NOT consume a view and does NOT return ciphertext — it only tells the UI
 * whether to show the passphrase prompt vs. a "gone" page. Returns `null` for
 * gone/expired/never-existed (again, all identical).
 *
 * NOTE: this is a deliberate, careful exception to "reads burn". It reveals only
 * existence + the passphrase flag (both non-secret), never the ciphertext, and
 * the actual burn still happens exactly once at /api/secret/[id]/reveal.
 */
export async function peekSecretMeta(
  id: string
): Promise<{ hasPassphrase: boolean; hasFile: boolean } | null> {
  const now = new Date();
  const row = await prisma.secret.findUnique({
    where: { id },
    select: { expiresAt: true, views: true, maxViews: true, hasPassphrase: true, fileCiphertext: true },
  });
  if (!row) return null;
  if (row.expiresAt <= now || row.views >= row.maxViews) return null;
  return { hasPassphrase: row.hasPassphrase, hasFile: Boolean(row.fileCiphertext) };
}

/**
 * Sender early-destroy. Presenting the raw manage token (whose hash matches)
 * deletes the secret immediately. Returns true if something was destroyed.
 * Wrong/empty token → false (and we leak nothing). Constant-ish: we look up by
 * id then compare the hash, returning the same shape regardless.
 */
export async function destroySecret(id: string, manageToken: string): Promise<boolean> {
  if (!manageToken) return false;
  const tokenHash = hashManageToken(manageToken);
  const res = await prisma.secret.deleteMany({ where: { id, manageTokenHash: tokenHash } });
  return res.count > 0;
}

/**
 * Sweep expired secrets. Called opportunistically (on access) and by an optional
 * periodic tick. Returns how many rows it purged.
 */
export async function purgeExpired(): Promise<number> {
  const res = await prisma.secret.deleteMany({ where: { expiresAt: { lte: new Date() } } });
  return res.count;
}
