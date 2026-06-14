// End-to-end acceptance flow against the REAL running app (dev server on :3111),
// simulating the BROWSER with Node's webcrypto — the same primitives the browser
// uses. This is the proof that the cryptography and the destruction rules work.
//
// It mirrors the SPEC acceptance:
//   1. ZERO-KNOWLEDGE: encrypt locally, POST only ciphertext → assert the POST
//      body and the STORED SQLite ROW contain the ciphertext and NOT the
//      plaintext or the key (we query the DB directly).
//   2. retrieve once → decrypt successfully (round-trip through the live API).
//   3. retrieve again → GONE (the row was deleted; burn-after-read).
//   4. concurrent double-read RACE → exactly one of two simultaneous reads wins.
//   5. N-view secret → N successful reads, then gone.
//   6. expiry → an expired secret reads as "gone" (and is purged).
//   7. passphrase path → wrong passphrase fails, right passphrase decrypts.
//   8. manage-token early destroy → DELETE with the token removes it.
//   9. webhook → a real local receiver gets the "viewed" ping.
//  10. enumeration resistance → a random id and a burned id return identical 404s.
//
// Zero credentials. Run the dev server first (npm run dev), then: npm run e2e
// (You can also: BASE_URL=http://localhost:3111 node scripts/e2e.mjs)

import { webcrypto } from "node:crypto";
import http from "node:http";

const BASE = process.env.BASE_URL || "http://localhost:3111";
let pass = 0;
let fail = 0;

function check(name, cond, detail = "") {
  if (cond) {
    pass++;
    console.log(`  ok  ${name}`);
  } else {
    fail++;
    console.log(`FAIL  ${name} ${detail}`);
  }
}

async function j(method, path, body, headers = {}) {
  const res = await fetch(BASE + path, {
    method,
    headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
    redirect: "manual",
  });
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = text;
  }
  return { status: res.status, data };
}

// ————————————————————————————————————————————————————————————
// Browser-equivalent crypto, implemented with Node webcrypto. This is a tiny
// re-implementation of the app's seal/open so the harness depends on nothing but
// the standard API — exactly what runs in the recipient's browser.
// ————————————————————————————————————————————————————————————
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (u8) => Buffer.from(u8).toString("base64");
const unb64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
const b64url = (u8) => Buffer.from(u8).toString("base64url").replace(/=+$/, "");

async function importRawKey(keyBytes) {
  return webcrypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
}
async function deriveKey(keyBytes, passphrase, salt, iterations) {
  const passBytes = enc.encode(passphrase);
  const ikm = new Uint8Array(keyBytes.length + passBytes.length);
  ikm.set(keyBytes, 0);
  ikm.set(passBytes, keyBytes.length);
  const baseKey = await webcrypto.subtle.importKey("raw", ikm, { name: "PBKDF2" }, false, ["deriveKey"]);
  return webcrypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

/** Seal text (+ optional file) exactly like the create page does. */
async function seal(text, { passphrase, file } = {}) {
  const keyBytes = webcrypto.getRandomValues(new Uint8Array(32));
  let key, kdfSalt, kdfIterations;
  if (passphrase) {
    const salt = webcrypto.getRandomValues(new Uint8Array(16));
    kdfIterations = 310000;
    key = await deriveKey(keyBytes, passphrase, salt, kdfIterations);
    kdfSalt = b64(salt);
  } else {
    key = await importRawKey(keyBytes);
  }
  const note = { v: 1, text };
  let fileCiphertext, fileIv;
  if (file) {
    note.file = { name: file.name, type: file.type, size: file.bytes.length };
    const fIv = webcrypto.getRandomValues(new Uint8Array(12));
    const fCt = new Uint8Array(await webcrypto.subtle.encrypt({ name: "AES-GCM", iv: fIv }, key, file.bytes));
    fileCiphertext = b64(fCt);
    fileIv = b64(fIv);
  }
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await webcrypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(note)))
  );
  return {
    ciphertext: b64(ct),
    iv: b64(iv),
    keyB64Url: b64url(keyBytes),
    kdfSalt,
    kdfIterations,
    fileCiphertext,
    fileIv,
  };
}

/** Open an envelope returned by /reveal, like the read page does. */
async function open(env, keyB64Url, passphrase) {
  const keyBytes = new Uint8Array(Buffer.from(keyB64Url, "base64url"));
  let key;
  if (env.kdfSalt) {
    key = await deriveKey(keyBytes, passphrase ?? "", unb64(env.kdfSalt), env.kdfIterations ?? 310000);
  } else {
    key = await importRawKey(keyBytes);
  }
  const noteBytes = new Uint8Array(
    await webcrypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(env.iv) }, key, unb64(env.ciphertext))
  );
  const note = JSON.parse(dec.decode(noteBytes));
  const out = { text: note.text };
  if (note.file && env.fileCiphertext && env.fileIv) {
    const fileBytes = new Uint8Array(
      await webcrypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(env.fileIv) }, key, unb64(env.fileCiphertext))
    );
    out.file = { bytes: fileBytes, name: note.file.name, type: note.file.type };
  }
  return out;
}

// ————————————————————————————————————————————————————————————
// Direct DB access — the heart of the zero-knowledge proof. We read the stored
// row straight out of SQLite and assert it holds ciphertext, never the secret.
// ————————————————————————————————————————————————————————————
async function withPrisma(fn) {
  const { PrismaClient } = await import("@prisma/client");
  const prisma = new PrismaClient();
  try {
    return await fn(prisma);
  } finally {
    await prisma.$disconnect();
  }
}

async function main() {
  console.log(`== VaultStuff e2e against ${BASE} ==`);

  // Sanity: server reachable.
  try {
    await fetch(BASE + "/");
  } catch (e) {
    console.error(`\nCannot reach ${BASE}. Is the dev server running? (npm run dev)\n`, e.message);
    process.exit(1);
  }

  // ——— 1. ZERO-KNOWLEDGE: create, then assert the wire + the DB hold no secret ———
  console.log("== 1. zero-knowledge (the whole point) ==");
  const PLAINTEXT = "correct-horse-battery-staple-🔑-super-secret-value";
  const sealed = await seal(PLAINTEXT);

  // The POST body we send must NOT contain the plaintext or the key.
  const postBody = {
    ciphertext: sealed.ciphertext,
    iv: sealed.iv,
    expiry: "1h",
    maxViews: 1,
  };
  const bodyStr = JSON.stringify(postBody);
  check("POST body carries ciphertext", bodyStr.includes(sealed.ciphertext));
  check("POST body does NOT contain the plaintext", !bodyStr.includes(PLAINTEXT));
  check("POST body does NOT contain the URL key", !bodyStr.includes(sealed.keyB64Url));

  const created = await j("POST", "/api/secret", postBody);
  check("create returns 201 + id + manageToken", created.status === 201 && created.data.id && created.data.manageToken, JSON.stringify(created.data).slice(0, 160));
  const id = created.data.id;
  const manageToken = created.data.manageToken;
  check("secret id is large + URL-safe (>=24 chars, base64url)", typeof id === "string" && id.length >= 24 && /^[A-Za-z0-9_-]+$/.test(id), `id=${id}`);

  // Now inspect the STORED ROW directly in SQLite.
  await withPrisma(async (prisma) => {
    const row = await prisma.secret.findUnique({ where: { id } });
    check("row exists in DB after create", Boolean(row));
    const blob = JSON.stringify(row);
    check("stored row contains the ciphertext", row && row.ciphertext === sealed.ciphertext);
    check("stored row does NOT contain the plaintext (zero-knowledge)", !blob.includes(PLAINTEXT));
    check("stored row does NOT contain the URL key (zero-knowledge)", !blob.includes(sealed.keyB64Url));
    check("DB stores ONLY the manage-token HASH, not the token", row && !blob.includes(manageToken) && /^[0-9a-f]{64}$/.test(row.manageTokenHash), row ? row.manageTokenHash : "no row");

    // The schema must have NO column that could hold the plaintext or the
    // decryption key. (Note: `hasPassphrase` is a boolean FLAG, and `kdfSalt`/
    // `kdfIterations` are non-secret KDF params — none of these can decrypt
    // anything, so they're explicitly allowed.)
    const cols = await prisma.$queryRawUnsafe("PRAGMA table_info(Secret)");
    const names = cols.map((c) => c.name);
    const forbidden = (n) =>
      /plaintext|cleartext|secretkey|decryptionkey|(^|_)password($|_)|(^|_)passphrase($|_)/i.test(n) ||
      /^key$|_key$|^key_/i.test(n);
    check("Secret table has NO plaintext/key column", !names.some(forbidden), names.join(","));
  });

  // ——— 2. retrieve once → decrypt successfully ———
  console.log("== 2. retrieve once + decrypt ==");
  const rev1 = await j("POST", `/api/secret/${id}/reveal`);
  check("first reveal returns 200 + ciphertext", rev1.status === 200 && rev1.data.ciphertext === sealed.ciphertext);
  const opened = await open(rev1.data, sealed.keyB64Url);
  check("decrypted plaintext matches the original", opened.text === PLAINTEXT, `got=${opened.text}`);

  // ——— 3. retrieve again → GONE (row deleted) ———
  console.log("== 3. burn-after-read (second read is gone) ==");
  const rev2 = await j("POST", `/api/secret/${id}/reveal`);
  check("second reveal returns 404 (burned)", rev2.status === 404, `status=${rev2.status}`);
  await withPrisma(async (prisma) => {
    const row = await prisma.secret.findUnique({ where: { id } });
    check("row is DELETED from DB after the one read", row === null);
  });

  // ——— 4. concurrent double-read RACE → exactly one wins ———
  console.log("== 4. concurrent double-read race ==");
  const raceSealed = await seal("race-winner-only");
  const raceCreated = await j("POST", "/api/secret", { ciphertext: raceSealed.ciphertext, iv: raceSealed.iv, expiry: "1h", maxViews: 1 });
  const raceId = raceCreated.data.id;
  // Fire several simultaneous reveals at the SAME one-time secret.
  const N = 8;
  const results = await Promise.all(Array.from({ length: N }, () => j("POST", `/api/secret/${raceId}/reveal`)));
  const winners = results.filter((r) => r.status === 200);
  const losers = results.filter((r) => r.status === 404);
  check(`exactly ONE of ${N} concurrent reads wins`, winners.length === 1, `winners=${winners.length}, losers=${losers.length}`);
  check(`the other ${N - 1} get 404 (gone)`, losers.length === N - 1, `losers=${losers.length}`);
  if (winners.length === 1) {
    const ow = await open(winners[0].data, raceSealed.keyB64Url);
    check("the single winner decrypts correctly", ow.text === "race-winner-only");
  }
  await withPrisma(async (prisma) => {
    const row = await prisma.secret.findUnique({ where: { id: raceId } });
    check("raced row is deleted after the contest", row === null);
  });

  // ——— 5. N-view secret → N reads then gone ———
  console.log("== 5. N-view secret ==");
  const nSealed = await seal("three-times-then-gone");
  const nCreated = await j("POST", "/api/secret", { ciphertext: nSealed.ciphertext, iv: nSealed.iv, expiry: "1h", maxViews: 3 });
  const nId = nCreated.data.id;
  let nOk = 0;
  for (let i = 0; i < 3; i++) {
    const r = await j("POST", `/api/secret/${nId}/reveal`);
    if (r.status === 200) {
      nOk++;
      const o = await open(r.data, nSealed.keyB64Url);
      if (o.text !== "three-times-then-gone") nOk = -100;
    }
  }
  check("a 3-view secret reveals 3 times", nOk === 3, `ok=${nOk}`);
  const nFourth = await j("POST", `/api/secret/${nId}/reveal`);
  check("the 4th read is 404 (gone)", nFourth.status === 404, `status=${nFourth.status}`);

  // ——— 6. expiry → expired reads as gone + is purged ———
  console.log("== 6. expiry ==");
  const expSealed = await seal("expired-secret");
  const expCreated = await j("POST", "/api/secret", { ciphertext: expSealed.ciphertext, iv: expSealed.iv, expiry: "1h", maxViews: 1 });
  const expId = expCreated.data.id;
  // Backdate its expiry directly in the DB (the harness owns the DB) to simulate
  // the passage of time without sleeping for an hour.
  await withPrisma(async (prisma) => {
    await prisma.secret.update({ where: { id: expId }, data: { expiresAt: new Date(Date.now() - 1000) } });
  });
  const peekExpired = await j("GET", `/api/secret/${expId}`);
  check("metadata peek on an expired secret is 404", peekExpired.status === 404, `status=${peekExpired.status}`);
  const revExpired = await j("POST", `/api/secret/${expId}/reveal`);
  check("reveal of an expired secret is 404 (gone)", revExpired.status === 404, `status=${revExpired.status}`);
  await withPrisma(async (prisma) => {
    const row = await prisma.secret.findUnique({ where: { id: expId } });
    check("expired row is purged on access", row === null);
  });

  // ——— 7. passphrase path → wrong fails, right decrypts ———
  console.log("== 7. passphrase layer ==");
  const PASS = "the-shared-passphrase";
  const ppSealed = await seal("passphrase-protected-secret", { passphrase: PASS });
  check("passphrase seal produced a KDF salt + iterations", Boolean(ppSealed.kdfSalt) && ppSealed.kdfIterations > 0);
  const ppCreated = await j("POST", "/api/secret", {
    ciphertext: ppSealed.ciphertext,
    iv: ppSealed.iv,
    expiry: "1h",
    maxViews: 2, // 2 views so we can try wrong THEN right against the live API
    kdfSalt: ppSealed.kdfSalt,
    kdfIterations: ppSealed.kdfIterations,
  });
  const ppId = ppCreated.data.id;
  // The server must store the salt but never the passphrase.
  await withPrisma(async (prisma) => {
    const row = await prisma.secret.findUnique({ where: { id: ppId } });
    check("DB stores kdfSalt + hasPassphrase, NOT the passphrase", row && row.hasPassphrase && row.kdfSalt && !JSON.stringify(row).includes(PASS));
  });
  // The metadata peek tells the read page a passphrase is needed.
  const ppMeta = await j("GET", `/api/secret/${ppId}`);
  check("peek reports hasPassphrase=true", ppMeta.status === 200 && ppMeta.data.hasPassphrase === true);
  // Reveal #1: decrypt with the WRONG passphrase → throws client-side.
  const ppRev1 = await j("POST", `/api/secret/${ppId}/reveal`);
  let wrongFailed = false;
  try {
    await open(ppRev1.data, ppSealed.keyB64Url, "WRONG-passphrase");
  } catch {
    wrongFailed = true;
  }
  check("wrong passphrase fails to decrypt (GCM tag rejects)", wrongFailed);
  // Reveal #2: decrypt with the RIGHT passphrase → works.
  const ppRev2 = await j("POST", `/api/secret/${ppId}/reveal`);
  const ppOpened = await open(ppRev2.data, ppSealed.keyB64Url, PASS);
  check("right passphrase decrypts correctly", ppOpened.text === "passphrase-protected-secret", `got=${ppOpened.text}`);

  // ——— 8. manage-token early destroy ———
  console.log("== 8. manage-token early destroy ==");
  const mSealed = await seal("destroy-me-early");
  const mCreated = await j("POST", "/api/secret", { ciphertext: mSealed.ciphertext, iv: mSealed.iv, expiry: "1h", maxViews: 1 });
  const mId = mCreated.data.id;
  const mToken = mCreated.data.manageToken;
  // Wrong token must NOT destroy it.
  const badDestroy = await j("DELETE", `/api/secret/${mId}`, { token: "not-the-token" });
  check("destroy with WRONG token reports destroyed=false", badDestroy.status === 200 && badDestroy.data.destroyed === false);
  const stillThere = await j("GET", `/api/secret/${mId}`);
  check("secret still exists after a bad destroy attempt", stillThere.status === 200);
  // Right token destroys it (try the Bearer header form too).
  const goodDestroy = await j("DELETE", `/api/secret/${mId}`, undefined, { Authorization: `Bearer ${mToken}` });
  check("destroy with the RIGHT token reports destroyed=true", goodDestroy.status === 200 && goodDestroy.data.destroyed === true);
  const goneAfterDestroy = await j("POST", `/api/secret/${mId}/reveal`);
  check("a destroyed secret reveals as 404 (gone)", goneAfterDestroy.status === 404);
  await withPrisma(async (prisma) => {
    const row = await prisma.secret.findUnique({ where: { id: mId } });
    check("manage-destroyed row is deleted from DB", row === null);
  });

  // ——— 9. view webhook fires (spin a local receiver) ———
  console.log("== 9. view webhook ==");
  let webhookHit = null;
  const receiver = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      try {
        webhookHit = JSON.parse(body);
      } catch {
        webhookHit = { raw: body };
      }
      res.writeHead(200);
      res.end("ok");
    });
  });
  await new Promise((r) => receiver.listen(0, "127.0.0.1", r));
  const port = receiver.address().port;
  const webhookUrl = `http://127.0.0.1:${port}/hook`;

  const wSealed = await seal("webhook-secret");
  const wCreated = await j("POST", "/api/secret", { ciphertext: wSealed.ciphertext, iv: wSealed.iv, expiry: "1h", maxViews: 1, webhookUrl });
  const wId = wCreated.data.id;
  await j("POST", `/api/secret/${wId}/reveal`);
  // Wait briefly for the fire-and-forget webhook.
  for (let i = 0; i < 30 && !webhookHit; i++) {
    await new Promise((r) => setTimeout(r, 100));
  }
  receiver.close();
  check("webhook receiver got a POST when the secret was viewed", Boolean(webhookHit), JSON.stringify(webhookHit));
  check("webhook payload is the 'secret.viewed' event with the id", webhookHit && webhookHit.event === "secret.viewed" && webhookHit.id === wId, JSON.stringify(webhookHit));
  check("webhook payload carries NO secret material", webhookHit && !JSON.stringify(webhookHit).includes("webhook-secret") && !JSON.stringify(webhookHit).includes(wSealed.keyB64Url));

  // ——— 10. enumeration resistance: random id == burned id (identical 404s) ———
  console.log("== 10. enumeration resistance ==");
  const randomId = b64url(webcrypto.getRandomValues(new Uint8Array(24)));
  const missRandom = await j("GET", `/api/secret/${randomId}`);
  const missBurned = await j("GET", `/api/secret/${id}`); // id from step 1, already burned
  check("never-existed id → 404", missRandom.status === 404);
  check("burned id → 404", missBurned.status === 404);
  check("'gone' and 'never existed' are INDISTINGUISHABLE (same status + body)", missRandom.status === missBurned.status && JSON.stringify(missRandom.data) === JSON.stringify(missBurned.data), `${JSON.stringify(missRandom.data)} vs ${JSON.stringify(missBurned.data)}`);
  const revealRandom = await j("POST", `/api/secret/${randomId}/reveal`);
  check("reveal of a random id → 404 (no leak)", revealRandom.status === 404);

  // ——— 11. validation: malformed creates rejected ———
  console.log("== 11. input validation ==");
  const noCt = await j("POST", "/api/secret", { iv: sealed.iv, expiry: "1h" });
  check("create without ciphertext → 400", noCt.status === 400);
  const badExpiry = await j("POST", "/api/secret", { ciphertext: sealed.ciphertext, iv: sealed.iv, expiry: "99y" });
  check("create with invalid expiry → 400", badExpiry.status === 400);
  const badWebhook = await j("POST", "/api/secret", { ciphertext: sealed.ciphertext, iv: sealed.iv, expiry: "1h", webhookUrl: "not-a-url" });
  check("create with invalid webhook URL → 400", badWebhook.status === 400);

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error("e2e crashed:", e);
  process.exit(1);
});
