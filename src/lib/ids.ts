import { webcrypto, createHash } from "node:crypto";

/**
 * Enumeration-resistant identifiers. These run on the SERVER (Node), so we use
 * Node's webcrypto CSPRNG directly — no `Math.random`, ever.
 *
 * - Secret ids are 24 random bytes → 32 base64url chars (~192 bits). At that
 *   width, guessing a live id is computationally hopeless, which is half of the
 *   enumeration-resistance story (the other half: "gone" and "never existed"
 *   return identically; see lib/secrets.ts).
 * - Manage tokens are 32 random bytes (~256 bits), returned ONCE to the sender.
 *   We persist only their SHA-256 hash, so a DB dump can't destroy secrets.
 */

const ID_BYTES = 24;
const MANAGE_TOKEN_BYTES = 32;

function randomBase64Url(bytes: number): string {
  const buf = webcrypto.getRandomValues(new Uint8Array(bytes));
  // Node Buffer gives us base64url directly; strip any padding to be safe.
  return Buffer.from(buf).toString("base64url").replace(/=+$/, "");
}

/** A fresh secret id: 24 random bytes as base64url (32 chars). */
export function newSecretId(): string {
  return randomBase64Url(ID_BYTES);
}

/** A fresh manage token: 32 random bytes as base64url. Shown to sender once. */
export function newManageToken(): string {
  return randomBase64Url(MANAGE_TOKEN_BYTES);
}

/** SHA-256 hex of a manage token — what we store and what we compare against. */
export function hashManageToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}
