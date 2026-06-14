import { describe, it, expect } from "vitest";
import { webcrypto } from "node:crypto";
import { sealSecret, openSecret } from "@/lib/payload";

// Same webcrypto wiring as crypto.test — the app payload layer is isomorphic too.
if (!(globalThis as { crypto?: Crypto }).crypto) {
  (globalThis as unknown as { crypto: Crypto }).crypto = webcrypto as unknown as Crypto;
}

describe("payload seal/open (note + file envelope)", () => {
  it("round-trips a plain text note", async () => {
    const sealed = await sealSecret({ text: "ssh-key-xyz" });
    const opened = await openSecret({
      ciphertext: sealed.ciphertext,
      iv: sealed.iv,
      keyB64Url: sealed.keyB64Url,
    });
    expect(opened.text).toBe("ssh-key-xyz");
    expect(opened.file).toBeUndefined();
    // No passphrase → no KDF params emitted.
    expect(sealed.kdfSalt).toBeUndefined();
  });

  it("round-trips a note + encrypted file, recovering name/type/bytes", async () => {
    const fileBytes = webcrypto.getRandomValues(new Uint8Array(2048));
    const sealed = await sealSecret({
      text: "see attached",
      file: { bytes: fileBytes, name: "key.pem", type: "application/x-pem-file" },
    });
    expect(sealed.fileCiphertext).toBeTruthy();
    expect(sealed.fileIv).toBeTruthy();

    const opened = await openSecret({
      ciphertext: sealed.ciphertext,
      iv: sealed.iv,
      keyB64Url: sealed.keyB64Url,
      fileCiphertext: sealed.fileCiphertext,
      fileIv: sealed.fileIv,
    });
    expect(opened.text).toBe("see attached");
    expect(opened.file?.name).toBe("key.pem");
    expect(opened.file?.type).toBe("application/x-pem-file");
    expect([...(opened.file?.bytes ?? [])]).toEqual([...fileBytes]);
  });

  it("the file name/type are NOT present in the stored ciphertext (E2E filename)", async () => {
    const sealed = await sealSecret({
      text: "x",
      file: { bytes: new Uint8Array([1, 2, 3]), name: "TOPSECRET.txt", type: "text/plain" },
    });
    // The note ciphertext is base64 — the cleartext filename must not appear.
    expect(sealed.ciphertext).not.toContain("TOPSECRET");
    expect(sealed.ciphertext.includes("TOPSECRET")).toBe(false);
  });

  it("round-trips with a passphrase; wrong passphrase fails", async () => {
    const sealed = await sealSecret({ text: "double-locked", passphrase: "p@ss" });
    expect(sealed.kdfSalt).toBeTruthy();
    expect(sealed.kdfIterations).toBeGreaterThan(0);

    const ok = await openSecret({
      ciphertext: sealed.ciphertext,
      iv: sealed.iv,
      keyB64Url: sealed.keyB64Url,
      passphrase: "p@ss",
      kdfSalt: sealed.kdfSalt,
      kdfIterations: sealed.kdfIterations,
    });
    expect(ok.text).toBe("double-locked");

    await expect(
      openSecret({
        ciphertext: sealed.ciphertext,
        iv: sealed.iv,
        keyB64Url: sealed.keyB64Url,
        passphrase: "WRONG",
        kdfSalt: sealed.kdfSalt,
        kdfIterations: sealed.kdfIterations,
      })
    ).rejects.toThrow();
  });
});
