import { describe, it, expect } from "vitest";
import { webcrypto } from "node:crypto";
import {
  KEY_BYTES,
  IV_BYTES,
  generateKeyBytes,
  generateIv,
  generateSalt,
  importAesKeyExtractableForUse,
  deriveKeyWithPassphrase,
  encryptBytes,
  decryptBytes,
  sealString,
  openString,
  bytesToBase64,
  base64ToBytes,
  bytesToBase64Url,
  base64UrlToBytes,
  utf8ToBytes,
  bytesToUtf8,
} from "@/lib/crypto";

// Node's webcrypto is the SAME primitive set the browser uses (crypto.subtle).
// Wire it onto globalThis so the isomorphic crypto module finds it under Node.
if (!(globalThis as { crypto?: Crypto }).crypto) {
  (globalThis as unknown as { crypto: Crypto }).crypto = webcrypto as unknown as Crypto;
}

describe("crypto primitives — sizes", () => {
  it("generates a 256-bit (32-byte) key", () => {
    const k = generateKeyBytes();
    expect(k.length).toBe(32);
    expect(KEY_BYTES).toBe(32);
  });

  it("generates a 96-bit (12-byte) IV", () => {
    const iv = generateIv();
    expect(iv.length).toBe(12);
    expect(IV_BYTES).toBe(12);
  });

  it("generates distinct random keys/IVs each call (not constant)", () => {
    const a = bytesToBase64(generateKeyBytes());
    const b = bytesToBase64(generateKeyBytes());
    expect(a).not.toBe(b);
    const ivA = bytesToBase64(generateIv());
    const ivB = bytesToBase64(generateIv());
    expect(ivA).not.toBe(ivB);
  });
});

describe("base64 / base64url / utf8 round-trips", () => {
  it("round-trips arbitrary bytes through base64", () => {
    const bytes = webcrypto.getRandomValues(new Uint8Array(100));
    expect([...base64ToBytes(bytesToBase64(bytes))]).toEqual([...bytes]);
  });

  it("base64url is URL-fragment safe and reversible", () => {
    const bytes = webcrypto.getRandomValues(new Uint8Array(64));
    const url = bytesToBase64Url(bytes);
    expect(url).not.toMatch(/[+/=]/); // no +, /, or padding
    expect([...base64UrlToBytes(url)]).toEqual([...bytes]);
  });

  it("round-trips unicode text", () => {
    const s = "héllo 🌍 — zero-knowledge ✓";
    expect(bytesToUtf8(utf8ToBytes(s))).toBe(s);
  });
});

describe("AES-GCM encrypt → decrypt round-trip", () => {
  it("recovers the exact plaintext bytes", async () => {
    const keyBytes = generateKeyBytes();
    const key = await importAesKeyExtractableForUse(keyBytes);
    const iv = generateIv();
    const plaintext = utf8ToBytes("correct horse battery staple");

    const ct = await encryptBytes(key, iv, plaintext);
    const pt = await decryptBytes(key, iv, ct);

    expect(bytesToUtf8(pt)).toBe("correct horse battery staple");
    // ciphertext must NOT equal plaintext, and must include the 16-byte GCM tag.
    expect(bytesToUtf8(ct)).not.toContain("correct horse");
    expect(ct.length).toBe(plaintext.length + 16);
  });

  it("sealString → openString round-trips (no passphrase)", async () => {
    const { envelope, keyB64Url } = await sealString("my-api-key-abc123");
    const out = await openString(envelope, keyB64Url);
    expect(out).toBe("my-api-key-abc123");
  });
});

describe("tamper detection (GCM auth tag)", () => {
  it("throws when a ciphertext byte is flipped", async () => {
    const keyBytes = generateKeyBytes();
    const key = await importAesKeyExtractableForUse(keyBytes);
    const iv = generateIv();
    const ct = await encryptBytes(key, iv, utf8ToBytes("sensitive"));

    const tampered = new Uint8Array(ct);
    tampered[0] ^= 0x01; // flip one bit

    await expect(decryptBytes(key, iv, tampered)).rejects.toThrow();
  });

  it("throws when the IV is wrong", async () => {
    const keyBytes = generateKeyBytes();
    const key = await importAesKeyExtractableForUse(keyBytes);
    const ct = await encryptBytes(key, generateIv(), utf8ToBytes("sensitive"));
    await expect(decryptBytes(key, generateIv(), ct)).rejects.toThrow();
  });

  it("throws when the key is wrong", async () => {
    const iv = generateIv();
    const key1 = await importAesKeyExtractableForUse(generateKeyBytes());
    const key2 = await importAesKeyExtractableForUse(generateKeyBytes());
    const ct = await encryptBytes(key1, iv, utf8ToBytes("sensitive"));
    await expect(decryptBytes(key2, iv, ct)).rejects.toThrow();
  });

  it("openString throws on a tampered envelope", async () => {
    const { envelope, keyB64Url } = await sealString("hunter2");
    const ctBytes = base64ToBytes(envelope.ciphertext);
    ctBytes[ctBytes.length - 1] ^= 0xff; // corrupt the tag region
    const bad = { ...envelope, ciphertext: bytesToBase64(ctBytes) };
    await expect(openString(bad, keyB64Url)).rejects.toThrow();
  });
});

describe("passphrase derivation (PBKDF2)", () => {
  it("the right passphrase decrypts, a wrong one throws", async () => {
    const { envelope, keyB64Url, saltB64, iterations } = await sealString("vault-secret", {
      passphrase: "open sesame",
    });
    expect(saltB64).toBeTruthy();
    expect(iterations).toBeGreaterThan(0);

    // correct passphrase
    const ok = await openString(envelope, keyB64Url, { passphrase: "open sesame", saltB64, iterations });
    expect(ok).toBe("vault-secret");

    // wrong passphrase → throws
    await expect(
      openString(envelope, keyB64Url, { passphrase: "wrong", saltB64, iterations })
    ).rejects.toThrow();
  });

  it("the URL key ALONE cannot decrypt a passphrase-protected secret", async () => {
    const { envelope, keyB64Url, saltB64, iterations } = await sealString("needs both", {
      passphrase: "the-passphrase",
    });
    // Having the link (keyB64Url) but no passphrase must fail.
    await expect(
      openString(envelope, keyB64Url, { passphrase: "", saltB64, iterations })
    ).rejects.toThrow();
  });

  it("the same passphrase with a different salt yields a different key", async () => {
    const keyBytes = generateKeyBytes();
    const saltA = generateSalt();
    const saltB = generateSalt();
    const iv = generateIv();
    const keyA = await deriveKeyWithPassphrase(keyBytes, "pw", saltA);
    const keyB = await deriveKeyWithPassphrase(keyBytes, "pw", saltB);
    const ct = await encryptBytes(keyA, iv, utf8ToBytes("x"));
    // Key derived with a different salt must NOT decrypt.
    await expect(decryptBytes(keyB, iv, ct)).rejects.toThrow();
  });
});
