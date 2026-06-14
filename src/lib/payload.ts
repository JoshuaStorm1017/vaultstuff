/**
 * The VaultStuff payload format — the app-level shape that gets encrypted.
 *
 * The NOTE ciphertext is the encryption of a small JSON object so that the file
 * NAME and MIME TYPE are themselves end-to-end encrypted (the server never sees
 * them — it only ever stores opaque ciphertext). The file BYTES are encrypted
 * separately (a second AES-GCM operation under the same key, different IV) so a
 * large attachment doesn't bloat the note round-trip and can be handled as bytes.
 *
 *   note JSON  = { v: 1, text: string, file?: { name, type, size } }
 *   file bytes = the raw attachment, encrypted on its own with `fileIv`
 *
 * Both are sealed under the SAME key (the 256-bit URL-fragment key, optionally
 * run through PBKDF2 with the passphrase). This module is browser-only.
 */

import {
  generateKeyBytes,
  generateIv,
  generateSalt,
  deriveKeyWithPassphrase,
  importAesKeyExtractableForUse,
  encryptBytes,
  decryptBytes,
  bytesToBase64,
  base64ToBytes,
  bytesToBase64Url,
  base64UrlToBytes,
  utf8ToBytes,
  bytesToUtf8,
  PBKDF2_ITERATIONS,
} from "./crypto";

export const PAYLOAD_VERSION = 1;

export type FileMeta = { name: string; type: string; size: number };

export type NotePayload = {
  v: number;
  text: string;
  file?: FileMeta;
};

export type SealResult = {
  /** base64 ciphertext of the note JSON. */
  ciphertext: string;
  /** base64 IV for the note. */
  iv: string;
  /** base64url 256-bit key for the URL fragment. */
  keyB64Url: string;
  /** passphrase layer (present iff a passphrase was supplied). */
  kdfSalt?: string;
  kdfIterations?: number;
  /** encrypted attachment (present iff a file was supplied). */
  fileCiphertext?: string;
  fileIv?: string;
};

/**
 * Seal a note (+ optional file) for sending. Generates a fresh 256-bit key and
 * IVs in the browser, encrypts everything, and returns the base64 envelopes plus
 * the base64url key destined for the URL fragment.
 */
export async function sealSecret(input: {
  text: string;
  file?: { bytes: Uint8Array; name: string; type: string };
  passphrase?: string;
}): Promise<SealResult> {
  const keyBytes = generateKeyBytes();

  // Derive the working CryptoKey: PBKDF2(key ‖ passphrase) if a passphrase is
  // set, otherwise import the raw key bytes directly.
  let key: CryptoKey;
  let kdfSalt: string | undefined;
  let kdfIterations: number | undefined;
  if (input.passphrase) {
    const salt = generateSalt();
    kdfIterations = PBKDF2_ITERATIONS;
    key = await deriveKeyWithPassphrase(keyBytes, input.passphrase, salt, kdfIterations);
    kdfSalt = bytesToBase64(salt);
  } else {
    key = await importAesKeyExtractableForUse(keyBytes);
  }

  // Build + encrypt the note JSON (carries the file name/type so they stay E2E).
  const note: NotePayload = { v: PAYLOAD_VERSION, text: input.text };
  let fileCiphertext: string | undefined;
  let fileIv: string | undefined;
  if (input.file) {
    note.file = { name: input.file.name, type: input.file.type, size: input.file.bytes.length };
    const fIv = generateIv();
    const fCt = await encryptBytes(key, fIv, input.file.bytes);
    fileCiphertext = bytesToBase64(fCt);
    fileIv = bytesToBase64(fIv);
  }

  const noteIv = generateIv();
  const noteCt = await encryptBytes(key, noteIv, utf8ToBytes(JSON.stringify(note)));

  return {
    ciphertext: bytesToBase64(noteCt),
    iv: bytesToBase64(noteIv),
    keyB64Url: bytesToBase64Url(keyBytes),
    kdfSalt,
    kdfIterations,
    fileCiphertext,
    fileIv,
  };
}

export type OpenedSecret = {
  text: string;
  file?: { bytes: Uint8Array; name: string; type: string };
};

/**
 * Open a sealed secret in the recipient's browser. `keyB64Url` comes from
 * `location.hash`. Throws on any failure (tamper / wrong key / wrong passphrase)
 * — the caller treats a throw as "couldn't decrypt".
 */
export async function openSecret(input: {
  ciphertext: string;
  iv: string;
  keyB64Url: string;
  passphrase?: string;
  kdfSalt?: string | null;
  kdfIterations?: number | null;
  fileCiphertext?: string | null;
  fileIv?: string | null;
}): Promise<OpenedSecret> {
  const keyBytes = base64UrlToBytes(input.keyB64Url);

  let key: CryptoKey;
  if (input.kdfSalt) {
    const salt = base64ToBytes(input.kdfSalt);
    key = await deriveKeyWithPassphrase(
      keyBytes,
      input.passphrase ?? "",
      salt,
      input.kdfIterations ?? PBKDF2_ITERATIONS
    );
  } else {
    key = await importAesKeyExtractableForUse(keyBytes);
  }

  const noteBytes = await decryptBytes(key, base64ToBytes(input.iv), base64ToBytes(input.ciphertext));
  const note = JSON.parse(bytesToUtf8(noteBytes)) as NotePayload;

  const out: OpenedSecret = { text: note.text };

  if (note.file && input.fileCiphertext && input.fileIv) {
    const fileBytes = await decryptBytes(
      key,
      base64ToBytes(input.fileIv),
      base64ToBytes(input.fileCiphertext)
    );
    out.file = { bytes: fileBytes, name: note.file.name, type: note.file.type };
  }

  return out;
}
