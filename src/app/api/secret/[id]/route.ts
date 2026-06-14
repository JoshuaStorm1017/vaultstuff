import { NextRequest } from "next/server";
import { peekSecretMeta, destroySecret } from "@/lib/secrets";
import { rateLimit, clientIp } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * GET /api/secret/[id] — NON-destructive metadata peek for the read page's first
 * render. Returns ONLY whether the secret is still claimable and whether it needs
 * a passphrase / has a file. It does NOT consume a view and NEVER returns
 * ciphertext. The actual burn happens at POST .../reveal.
 *
 * A miss (gone / expired / never existed) returns 404 with the SAME body in all
 * cases, so ids can't be probed (enumeration resistance).
 */
export async function GET(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;

  // Reads are the enumeration surface — rate-limit hard per IP.
  if (!rateLimit(`read:${clientIp(req)}`, { capacity: 60, refillPerSec: 2 })) {
    return Response.json({ error: "Too many requests." }, { status: 429 });
  }

  const meta = await peekSecretMeta(id);
  if (!meta) {
    // Indistinguishable "gone": identical to a never-existed id.
    return Response.json({ error: "This secret is gone or never existed." }, { status: 404 });
  }
  return Response.json({ exists: true, hasPassphrase: meta.hasPassphrase, hasFile: meta.hasFile });
}

/**
 * DELETE /api/secret/[id] — sender early-destroy. Requires the raw manage token
 * (Authorization: Bearer <token>, or ?token=, or JSON { token }). The token's
 * hash must match the stored hash. Always returns the same shape whether or not
 * the id existed, so it can't be used to probe ids.
 */
export async function DELETE(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;

  if (!rateLimit(`destroy:${clientIp(req)}`, { capacity: 30, refillPerSec: 1 })) {
    return Response.json({ error: "Too many requests." }, { status: 429 });
  }

  let token = "";
  const auth = req.headers.get("authorization");
  if (auth?.startsWith("Bearer ")) token = auth.slice(7).trim();
  if (!token) token = req.nextUrl.searchParams.get("token") ?? "";
  if (!token) {
    try {
      const body = await req.json();
      token = (body?.token as string) ?? "";
    } catch {
      /* no body */
    }
  }

  const destroyed = await destroySecret(id, token);
  // Same 200 either way — don't reveal whether the id was real.
  return Response.json({ destroyed });
}
