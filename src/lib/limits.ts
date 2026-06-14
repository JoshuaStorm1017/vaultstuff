/**
 * Shared limits + the allowed expiry/view options. Imported by both the API
 * (server-side validation) and the create page (client-side UI), so the two can
 * never drift. Everything here is non-secret operational policy.
 */

// Attachment cap. The DB stores base64 ciphertext (~33% larger than raw bytes),
// and AES-GCM adds a 16-byte tag, so we cap on the *ciphertext byte length* with
// generous headroom. ~5 MB plaintext default.
export const MAX_FILE_BYTES_PLAINTEXT = 5 * 1024 * 1024; // 5 MB
// Hard ceiling on the stored ciphertext (base64 string length). Guards the API
// regardless of what the client claims. 5MB raw → ~6.7MB base64; pad to 8MB.
export const MAX_CIPHERTEXT_B64_CHARS = 8 * 1024 * 1024;
// The note payload itself (a JSON blob: { text, file? } encrypted) — cap its
// base64 ciphertext too, so a giant pasted note can't blow up the row.
export const MAX_NOTE_CIPHERTEXT_B64_CHARS = 256 * 1024; // ~192 KB of plaintext

// Allowed lifetimes. value = label key; ms = duration. Keep these in lockstep
// with the create UI's expiry selector.
export const EXPIRY_OPTIONS = [
  { key: "5m", label: "5 minutes", ms: 5 * 60_000 },
  { key: "1h", label: "1 hour", ms: 60 * 60_000 },
  { key: "1d", label: "1 day", ms: 24 * 60 * 60_000 },
  { key: "7d", label: "7 days", ms: 7 * 24 * 60 * 60_000 },
] as const;

export type ExpiryKey = (typeof EXPIRY_OPTIONS)[number]["key"];

export function expiryMsForKey(key: string): number | null {
  return EXPIRY_OPTIONS.find((o) => o.key === key)?.ms ?? null;
}

// View policy. 1 = classic burn-after-read (default). Up to this many for an
// N-view secret. Kept modest on purpose — this is a one-time-secret tool.
export const MAX_VIEWS_LIMIT = 100;
