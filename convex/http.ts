import { httpRouter } from "convex/server";
import { httpAction } from "./_generated/server";
import { internal } from "./_generated/api";
import { normalizeEvent } from "./model";

const http = httpRouter();

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}

for (const [path] of [
  ["/mcp/events"],
  ["/mcp/status"],
  ["/mcp/execute"],
] as const) {
  http.route({
    path,
    method: "POST",
    handler: httpAction(async (ctx, request) => {
      const auth = request.headers.get("Authorization") ?? "";
      if (!auth.startsWith("Bearer "))
        return json({ error: "Unauthorized" }, 401);
      const token = auth.slice(7);
      try {
        const raw = await request.text();
        if (raw.length > 32000)
          return json({ error: "Request too large" }, 413);
        let body: any;
        try {
          body = JSON.parse(raw);
        } catch {
          return json({ error: "Invalid JSON" }, 400);
        }
        if (!body || typeof body !== "object" || Array.isArray(body))
          return json({ error: "Invalid request" }, 400);
        if (path === "/mcp/events") {
          if (!Array.isArray(body.events) || body.events.length > 3)
            return json({ error: "Invalid events" }, 400);
          const result = await ctx.runMutation(internal.external.ingest, {
            token,
            events: body.events.map(normalizeEvent),
            ...(body.runId !== undefined ? { runId: body.runId } : {}),
            ...(body.task !== undefined ? { task: body.task } : {}),
          });
          return json(result);
        }
        if (path === "/mcp/status") {
          return json(
            await ctx.runMutation(internal.external.status, {
              token,
              eventId: body.eventId,
            }),
          );
        }
        return json(
          await ctx.runMutation(internal.external.execute, {
            token,
            eventId: body.eventId,
            hash: body.hash,
          }),
        );
      } catch (error: any) {
        const message =
          typeof error?.data === "string" ? error.data : "Invalid request.";
        return json(
          { error: message },
          message === "Invalid MCP token." ? 401 : 400,
        );
      }
    }),
  });
}

http.route({
  path: "/health",
  method: "GET",
  handler: httpAction(async () => json({ ok: true })),
});

export default http;
