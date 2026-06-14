/**
 * VaultStuff cryptography — the whole product lives here.
 *
 * This module is ISOMORPHIC on purpose: it touches only the standard Web Crypto
 * API (`crypto.subtle`) and base64/UTF-8 helpers that exist in both the browser
 * and Node (via `globalThis.crypto`, i.e. Node's `webcrypto`). That means the
 * EXACT primitives the browser uses to encrypt are the ones the unit tests and
 * the e2e harness exercise — no mock, no divergence.
 *
 * The contract:
 *   - AES-GCM, 256-bit key, random 96-bit (12-byte) IV per message.
 *   - The key is generated in the browser, exported as base64url, and placed in
 *     the URL FRAGMENT (`/s/<id>#<key>`). It is NEVER sent to the server.
 *   - GCM's authentication tag gives us tamper detection for free: any change to
 *     the ciphertext (or IV) makes `decrypt` throw instead of returning garbage.
 *   - Optional passphrase layer: the effective AES key is derived from
 *     PBKDF2(rawKeyBytes ‖ passphrase, salt). The server stores only the salt +
 *     iteration count, never the passphrase or the derived key.
 */

// Web Crypto, the same object in the browser (`window.crypto`) and in Node 18+
// (`globalThis.crypto`, backed by webcrypto). We reference it lazily so this
// module imports cleanly in every environment.
function subtle(): SubtleCrypto {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c?.subtle) {
    throw new Error("Web Crypto (crypto.subtle) is unavailable in this environment.");
  }
  return c.subtle;
}

function getRandomBytes(length: number): Uint8Array {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c?.getRandomValues) throw new Error("crypto.getRandomValues is unavailable.");
  return c.getRandomValues(new Uint8Array(length));
}

// AES-GCM-256, 96-bit IV — the parameters are fixed and non-negotiable.
export const KEY_BITS = 256;
export const KEY_BYTES = 32;
export const IV_BYTES = 12; // 96 bits, the GCM-recommended IV size
export const PBKDF2_ITERATIONS = 310_000; // OWASP-class default for PBKDF2-SHA256
export const SALT_BYTES = 16;

// ————————————————————————————————————————————————————————————————
// base64 / base64url / UTF-8 helpers (browser + Node, no Buffer dependency)
// ————————————————————————————————————————————————————————————————

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  // `btoa` exists in browsers and in modern Node globals.
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/** base64url (URL-fragment safe: no +, /, or = padding). */
export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(b64url: string): Uint8Array {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  return base64ToBytes(b64);
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function utf8ToBytes(s: string): Uint8Array {
  return encoder.encode(s);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

// ————————————————————————————————————————————————————————————————
// Key generation + derivation
// ————————————————————————————————————————————————————————————————

/** Generate a fresh random 256-bit key, returned as raw bytes. */
export function generateKeyBytes(): Uint8Array {
  return getRandomBytes(KEY_BYTES);
}

/** Generate a fresh random 96-bit IV, returned as raw bytes. */
export function generateIv(): Uint8Array {
  return getRandomBytes(IV_BYTES);
}

/** A random KDF salt for the passphrase layer. */
export function generateSalt(): Uint8Array {
  return getRandomBytes(SALT_BYTES);
}

/** Import raw 256-bit key bytes as a non-extractable AES-GCM CryptoKey. */
async function importAesKey(keyBytes: Uint8Array): Promise<CryptoKey> {
  if (keyBytes.length !== KEY_BYTES) {
    throw new Error(`Invalid key length: expected ${KEY_BYTES} bytes, got ${keyBytes.length}.`);
  }
  return subtle().importKey("raw", asArrayBufferView(keyBytes), { name: "AES-GCM", length: KEY_BITS }, false, [
    "encrypt",
    "decrypt",
  ]);
}

/**
 * Public wrapper for importing the raw URL key as an AES-GCM CryptoKey usable
 * for encrypt/decrypt (non-extractable — we never need to re-export it; the raw
 * bytes already live in the URL fragment). Used by the no-passphrase path in
 * lib/payload.ts. The name spells out the intent for call-site clarity.
 */
export async function importAesKeyExtractableForUse(keyBytes: Uint8Array): Promise<CryptoKey> {
  return importAesKey(keyBytes);
}

/**
 * Derive the effective AES key from the URL key bytes combined with a user
 * passphrase, via PBKDF2-SHA256. The PBKDF2 input keying material is the
 * concatenation (rawKeyBytes ‖ passphraseBytes), so BOTH the link and the
 * passphrase are required — someone who intercepts only the link still can't
 * decrypt, and the server (holding only the salt) can't derive anything.
 */
export async function deriveKeyWithPassphrase(
  keyBytes: Uint8Array,
  passphrase: string,
  salt: Uint8Array,
  iterations: number = PBKDF2_ITERATIONS
): Promise<CryptoKey> {
  const passBytes = utf8ToBytes(passphrase);
  const ikm = new Uint8Array(keyBytes.length + passBytes.length);
  ikm.set(keyBytes, 0);
  ikm.set(passBytes, keyBytes.length);

  const baseKey = await subtle().importKey("raw", asArrayBufferView(ikm), { name: "PBKDF2" }, false, ["deriveKey"]);
  return subtle().deriveKey(
    { name: "PBKDF2", salt: asArrayBufferView(salt), iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: KEY_BITS },
    false,
    ["encrypt", "decrypt"]
  );
}

// ————————————————————————————————————————————————————————————————
// Encrypt / decrypt (raw bytes — the lowest layer)
// ————————————————————————————————————————————————————————————————

/**
 * Encrypt arbitrary bytes with a given AES-GCM key + IV. Returns ciphertext
 * bytes (with the GCM tag appended by Web Crypto).
 */
export async function encryptBytes(key: CryptoKey, iv: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
  const ct = await subtle().encrypt({ name: "AES-GCM", iv: asArrayBufferView(iv) }, key, asArrayBufferView(plaintext));
  return new Uint8Array(ct);
}

/**
 * Decrypt AES-GCM ciphertext. Throws (does NOT return garbage) if the GCM
 * authentication tag fails — i.e. on any tampering, a wrong key, or a wrong
 * passphrase. Callers treat a throw as "could not decrypt".
 */
export async function decryptBytes(key: CryptoKey, iv: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array> {
  const pt = await subtle().decrypt({ name: "AES-GCM", iv: asArrayBufferView(iv) }, key, asArrayBufferView(ciphertext));
  return new Uint8Array(pt);
}

// ————————————————————————————————————————————————————————————————
// High-level helpers used by the create/read pages and the e2e harness
// ————————————————————————————————————————————————————————————————

export type SealedPayload = {
  /** base64 ciphertext (note payload). */
  ciphertext: string;
  /** base64 IV. */
  iv: string;
};

/**
 * Seal a UTF-8 string with a freshly generated (or supplied) key + IV. Returns
 * the base64 envelope plus the base64url key for the URL fragment. When a
 * passphrase is supplied, the key is run through PBKDF2 with `salt`.
 */
export async function sealString(
  plaintext: string,
  opts: { keyBytes?: Uint8Array; iv?: Uint8Array; passphrase?: string; salt?: Uint8Array; iterations?: number } = {}
): Promise<{ envelope: SealedPayload; keyB64Url: string; saltB64?: string; iterations?: number }> {
  const keyBytes = opts.keyBytes ?? generateKeyBytes();
  const iv = opts.iv ?? generateIv();
  let key: CryptoKey;
  let saltB64: string | undefined;
  let iterations: number | undefined;

  if (opts.passphrase) {
    const salt = opts.salt ?? generateSalt();
    iterations = opts.iterations ?? PBKDF2_ITERATIONS;
    key = await deriveKeyWithPassphrase(keyBytes, opts.passphrase, salt, iterations);
    saltB64 = bytesToBase64(salt);
  } else {
    key = await importAesKey(keyBytes);
  }

  const ct = await encryptBytes(key, iv, utf8ToBytes(plaintext));
  return {
    envelope: { ciphertext: bytesToBase64(ct), iv: bytesToBase64(iv) },
    keyB64Url: bytesToBase64Url(keyBytes),
    saltB64,
    iterations,
  };
}

/**
 * Open a sealed envelope back into a UTF-8 string. Throws if decryption fails
 * (tamper / wrong key / wrong passphrase). `keyB64Url` is the fragment key.
 */
export async function openString(
  envelope: SealedPayload,
  keyB64Url: string,
  opts: { passphrase?: string; saltB64?: string; iterations?: number } = {}
): Promise<string> {
  const keyBytes = base64UrlToBytes(keyB64Url);
  const iv = base64ToBytes(envelope.iv);
  const ciphertext = base64ToBytes(envelope.ciphertext);

  let key: CryptoKey;
  if (opts.passphrase || opts.saltB64) {
    if (!opts.saltB64) throw new Error("This secret needs a passphrase salt to decrypt.");
    const salt = base64ToBytes(opts.saltB64);
    key = await deriveKeyWithPassphrase(keyBytes, opts.passphrase ?? "", salt, opts.iterations ?? PBKDF2_ITERATIONS);
  } else {
    key = await importAesKey(keyBytes);
  }

  const pt = await decryptBytes(key, iv, ciphertext);
  return bytesToUtf8(pt);
}

/**
 * Some TS DOM lib versions type Web Crypto inputs as a `BufferSource` backed by a
 * plain `ArrayBuffer` and reject a `Uint8Array<ArrayBufferLike>` (which could, in
 * theory, sit on a `SharedArrayBuffer`). We copy the bytes into a freshly
 * allocated buffer and hand back that `ArrayBuffer` directly — unambiguously a
 * `BufferSource` — so the same code compiles for the browser and runs under
 * Node's webcrypto. The copy is cheap at our payload sizes and avoids any
 * aliasing surprises.
 */
function asArrayBufferView(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}
