import { NextRequest } from "next/server";
import { createSecret, SecretError } from "@/lib/secrets";
import { rateLimit, clientIp } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * POST /api/secret — store a PRE-ENCRYPTED secret.
 *
 * The body carries ONLY ciphertext + IV + non-secret metadata. The encryption
 * key is never part of this request: the browser keeps it and puts it in the URL
 * fragment. This endpoint is also the documented CLI/API surface for scripting
 * (encrypt yourself, POST the envelope). See README.
 *
 * Returns: { id, manageToken, url, expiresAt, maxViews }. The manageToken is
 * shown ONCE — we only store its hash.
 */
export async function POST(req: NextRequest) {
  // Rate-limit creates per IP: 20 burst, ~1/sec sustained.
  if (!rateLimit(`create:${clientIp(req)}`, { capacity: 20, refillPerSec: 1 })) {
    return Response.json({ error: "Too many requests. Slow down a moment." }, { status: 429 });
  }

  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return Response.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  try {
    const created = await createSecret({
      ciphertext: body.ciphertext as string,
      iv: body.iv as string,
      expiry: body.expiry as string,
      maxViews: body.maxViews as number | undefined,
      kdfSalt: (body.kdfSalt as string | null | undefined) ?? null,
      kdfIterations: (body.kdfIterations as number | null | undefined) ?? null,
      fileCiphertext: (body.fileCiphertext as string | null | undefined) ?? null,
      fileIv: (body.fileIv as string | null | undefined) ?? null,
      webhookUrl: (body.webhookUrl as string | null | undefined) ?? null,
    });

    return Response.json(
      {
        id: created.id,
        manageToken: created.manageToken,
        url: `/s/${created.id}`,
        expiresAt: created.expiresAt.toISOString(),
        maxViews: created.maxViews,
      },
      { status: 201 }
    );
  } catch (e) {
    if (e instanceof SecretError) {
      return Response.json({ error: e.message, field: e.field }, { status: e.status });
    }
    throw e;
  }
}
