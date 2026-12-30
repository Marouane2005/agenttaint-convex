import { v } from "convex/values";
import { internalMutation, type MutationCtx } from "./_generated/server";
import {
  controlViolation,
  eventFields,
  fail,
  limit,
  normalizeEvent,
  publishEvent,
  sha256,
} from "./model";
import { deleteRunData } from "./workspaces";

async function authenticate(ctx: MutationCtx, token: string) {
  if (!/^mcp_[a-f0-9]{64}$/.test(token)) return fail("Invalid MCP token.");
  const hash = await sha256(token);
  const ws = await ctx.db
    .query("workspaces")
    .withIndex("by_mcp", (q) => q.eq("mcpHash", hash))
    .unique();
  if (!ws) return fail("Invalid MCP token.");
  return ws;
}

async function verifyHash(tool: string, args: Record<string, string>) {
  // Match Python's sorted, compact JSON representation.
  const sorted: Record<string, string> = {};
  for (const k of Object.keys(args).sort()) sorted[k] = args[k];
  const argText =
    "{" +
    Object.keys(sorted)
      .map((k) => JSON.stringify(k) + ":" + JSON.stringify(sorted[k]))
      .join(",") +
    "}";
  return sha256(
    '{"arguments":' + argText + ',"tool":' + JSON.stringify(tool) + "}",
  );
}

export const ingest = internalMutation({
  args: {
    token: v.string(),
    runId: v.optional(v.id("runs")),
    task: v.optional(v.string()),
    events: v.array(v.object(eventFields)),
  },
  handler: async (ctx, args) => {
    const ws = await authenticate(ctx, args.token);
    await limit(ctx, `run:${ws._id}`, 120, 60_000);
    if (args.events.length === 0 || args.events.length > 3)
      return fail("Send between one and three events.");
    let run = args.runId ? await ctx.db.get(args.runId) : null;
    if (
      args.runId &&
      (!run || run.workspaceId !== ws._id || run.origin !== "mcp")
    )
      return fail("Run not found.");
    const now = Date.now();
    if (!run) {
      if (!args.task || !args.task.trim() || args.task.length > 1000)
        return fail("A task is required.");
      const runs = await ctx.db
        .query("runs")
        .withIndex("by_workspace", (q) => q.eq("workspaceId", ws._id))
        .order("asc")
        .take(40);
      for (let i = 0; i <= runs.length - 12; i++)
        await deleteRunData(ctx, runs[i]._id);
      const id = await ctx.db.insert("runs", {
        workspaceId: ws._id,
        scenario: "mcp",
        title: "Connected MCP session",
        agent: "connected-mcp",
        task: args.task,
        mode: ws.mode,
        origin: "mcp",
        status: "completed",
        createdAt: now,
        workflow: ["mcp"],
      });
      run = (await ctx.db.get(id))!;
    }
    const existing = await ctx.db
      .query("events")
      .withIndex("by_run", (q) => q.eq("runId", run!._id))
      .take(150);
    if (existing.length + args.events.length > 140)
      return fail("This MCP session is full. Start a new session.");

    let eventId;
    let status = "recorded";
    let skippedRead = false;
    for (const raw of args.events) {
      const data = normalizeEvent(raw);
      if (data.kind === "source" && skippedRead) continue;
      if (data.kind === "call") {
        const expected = await verifyHash(data.tool!, data.arguments!);
        if (expected !== data.hash)
          return fail("The call hash does not match its arguments.");
      }
      const id = await publishEvent(ctx, ws, run, data);
      const saved = (await ctx.db.get(id))!;
      if (data.kind === "call") {
        eventId = id;
        status = saved.status;
        skippedRead = saved.status === "blocked";
      } else if (!eventId) {
        status = "recorded";
      }
    }
    await ctx.db.patch(ws._id, { touchedAt: now });
    return { runId: run._id, status, ...(eventId ? { eventId } : {}) };
  },
});

export const status = internalMutation({
  args: { token: v.string(), eventId: v.id("events") },
  handler: async (ctx, { token, eventId }) => {
    const ws = await authenticate(ctx, token);
    const e = await ctx.db.get(eventId);
    if (!e || e.workspaceId !== ws._id) return fail("Event not found.");
    const run = await ctx.db.get(e.runId);
    if (!run || run.origin !== "mcp") return fail("Event not found.");
    return { status: e.status };
  },
});

export const execute = internalMutation({
  args: { token: v.string(), eventId: v.id("events"), hash: v.string() },
  handler: async (ctx, { token, eventId, hash }) => {
    const ws = await authenticate(ctx, token);
    const e = await ctx.db.get(eventId);
    if (!e || e.workspaceId !== ws._id || e.kind !== "call")
      return fail("Event not found.");
    const run = await ctx.db.get(e.runId);
    if (!run || run.origin !== "mcp") return fail("Event not found.");
    if (
      e.consumed ||
      e.hash !== hash ||
      (e.status !== "completed" && e.status !== "approved")
    )
      return { ok: false };
    if (
      controlViolation(ws, e.tool ?? "") ||
      (e.status === "approved" && ws.mode === "strict")
    ) {
      await ctx.db.patch(e._id, {
        status: "blocked",
        decision: "BLOCK",
        policy: "workspace-policy",
        explanation: "Workspace controls changed before execution.",
      });
      return { ok: false };
    }
    await ctx.db.patch(e._id, { consumed: true });
    return { ok: true };
  },
});
