/**
 * Fire-and-forget "viewed" webhook. When a sender supplies a webhook URL at
 * create time, we POST a tiny ping there the moment the secret is read, so they
 * know it landed. The payload carries NO secret material — only the id, an event
 * name, and a timestamp. Failures are swallowed: a flaky receiver must never
 * break a recipient's read.
 */
export async function fireViewWebhook(
  url: string,
  payload: { id: string; viewsRemaining: number }
): Promise<void> {
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": "VaultStuff-Webhook/1.0" },
      body: JSON.stringify({
        event: "secret.viewed",
        id: payload.id,
        viewsRemaining: payload.viewsRemaining,
        at: new Date().toISOString(),
      }),
      signal: controller.signal,
    }).finally(() => clearTimeout(timeout));
  } catch {
    // Intentionally ignored — the webhook is best-effort notification only.
  }
}
