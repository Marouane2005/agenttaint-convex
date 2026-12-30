// Optional server-side error reporting. Workspace content and tokens are never sent.
export async function reportError(): Promise<void> {
  const dsn = process.env.SENTRY_DSN;
  if (!dsn) return;
  try {
    const parsed = new URL(dsn);
    const project = parsed.pathname.split("/").filter(Boolean).pop();
    if (!project || !parsed.username) return;
    const eventId = Array.from(
      crypto.getRandomValues(new Uint8Array(16)),
      (b) => b.toString(16).padStart(2, "0"),
    ).join("");
    const event = {
      event_id: eventId,
      timestamp: Date.now() / 1000,
      platform: "javascript",
      level: "error",
      logger: "taintline",
      message: "Taintline inspection workflow failed",
      tags: { service: "taintline-convex" },
    };
    const envelope = [
      JSON.stringify({ event_id: eventId, dsn }),
      JSON.stringify({ type: "event" }),
      JSON.stringify(event),
    ].join(String.fromCharCode(10));
    await fetch(parsed.origin + "/api/" + project + "/envelope/", {
      method: "POST",
      headers: { "Content-Type": "application/x-sentry-envelope" },
      body: envelope,
      signal: AbortSignal.timeout(2000),
    });
  } catch {
    // Monitoring must not change enforcement behavior.
  }
}
