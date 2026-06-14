import { NextRequest, after } from "next/server";
import { consumeSecret } from "@/lib/secrets";
import { fireViewWebhook } from "@/lib/webhook";
import { rateLimit, clientIp } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * POST /api/secret/[id]/reveal — the BURNING read.
 *
 * This is the one endpoint that returns ciphertext, and it does so by ATOMICALLY
 * claiming a view (see consumeSecret). For a one-time secret the row is deleted
 * the instant it's read, so a second reveal returns "gone". Two simultaneous
 * reveals → exactly one gets the ciphertext.
 *
 * It returns the sealed envelope (ciphertext + IV + KDF params + optional file).
 * The recipient's browser supplies the key from the URL fragment and decrypts
 * locally; the server never sees the key or the plaintext.
 *
 * A miss returns 404 with an identical body in every case (gone / expired /
 * never existed / lost-the-race), so nothing about id existence leaks.
 */
export async function POST(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;

  if (!rateLimit(`reveal:${clientIp(req)}`, { capacity: 60, refillPerSec: 2 })) {
    return Response.json({ error: "Too many requests." }, { status: 429 });
  }

  const result = await consumeSecret(id);
  if (!result) {
    return Response.json({ error: "This secret is gone or never existed." }, { status: 404 });
  }

  // Fire the optional view webhook AFTER the response is sent — the recipient
  // gets their secret immediately, and Next's `after()` guarantees the ping
  // still runs (a bare detached promise can be dropped when the response ends).
  if (result.webhookUrl) {
    const webhookUrl = result.webhookUrl;
    const pingId = result.secret.id;
    const viewsRemaining = result.secret.viewsRemaining;
    after(async () => {
      await fireViewWebhook(webhookUrl, { id: pingId, viewsRemaining });
    });
  }

  return Response.json({
    ciphertext: result.secret.ciphertext,
    iv: result.secret.iv,
    hasPassphrase: result.secret.hasPassphrase,
    kdfSalt: result.secret.kdfSalt,
    kdfIterations: result.secret.kdfIterations,
    fileCiphertext: result.secret.fileCiphertext,
    fileIv: result.secret.fileIv,
    viewsRemaining: result.secret.viewsRemaining,
  });
}
