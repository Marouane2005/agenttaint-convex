import { v } from "convex/values";
import type { Doc } from "./_generated/dataModel";
import {
  internalMutation,
  mutation,
  query,
  type MutationCtx,
} from "./_generated/server";
import { internal } from "./_generated/api";
import {
  controlViolation,
  fail,
  limit,
  modeValidator,
  randomToken,
  requireWorkspace,
  sha256,
  TOOLS,
} from "./model";

export const create = mutation({
  args: {},
  handler: async (ctx) => {
    await limit(ctx, "global:workspaces", 600, 60 * 60 * 1000);
    const key = randomToken("ws_");
    const now = Date.now();
    await ctx.db.insert("workspaces", {
      keyHash: await sha256(key),
      createdAt: now,
      touchedAt: now,
      paused: false,
      mode: "standard",
      deniedTools: [],
    });
    return { key };
  },
});

export const dashboard = query({
  args: { key: v.string(), runId: v.optional(v.id("runs")) },
  handler: async (ctx, args) => {
    if (!/^ws_[a-f0-9]{64}$/.test(args.key)) return null;
    const keyHash = await sha256(args.key);
    const ws = await ctx.db
      .query("workspaces")
      .withIndex("by_key", (q) => q.eq("keyHash", keyHash))
      .unique();
    if (!ws) return null;
    const runs = await ctx.db
      .query("runs")
      .withIndex("by_workspace", (q) => q.eq("workspaceId", ws._id))
      .order("desc")
      .take(30);
    let selected: Doc<"runs"> | null = runs[0] ?? null;
    if (args.runId) {
      const requested = await ctx.db.get(args.runId);
      if (requested && requested.workspaceId === ws._id) selected = requested;
    }
    const events = selected
      ? await ctx.db
          .query("events")
          .withIndex("by_run", (q) => q.eq("runId", selected!._id))
          .take(150)
      : [];
    const pending = await ctx.db
      .query("events")
      .withIndex("by_workspace_status", (q) =>
        q.eq("workspaceId", ws._id).eq("status", "pending"),
      )
      .order("desc")
      .take(100);
    const recent = await ctx.db
      .query("events")
      .withIndex("by_workspace", (q) => q.eq("workspaceId", ws._id))
      .order("desc")
      .take(500);
    const calls = recent.filter((e) => e.kind === "call");
    return {
      workspace: {
        id: ws._id,
        createdAt: ws.createdAt,
        paused: ws.paused,
        mode: ws.mode,
        deniedTools: ws.deniedTools,
        mcpConnected: Boolean(ws.mcpHash),
      },
      runs,
      selected,
      events,
      pending,
      stats: {
        total: calls.length,
        allowed: calls.filter((e) => e.decision === "ALLOW").length,
        blocked: calls.filter((e) => e.decision === "BLOCK").length,
        pending: pending.length,
        executed: calls.filter(
          (e) => e.status === "completed" || e.status === "approved",
        ).length,
        averageLatency: calls.length
          ? Math.round(
              (calls.reduce((sum, e) => sum + (e.latency ?? 0), 0) /
                calls.length) *
                10,
            ) / 10
          : 0,
      },
    };
  },
});

export const audit = query({
  args: { key: v.string() },
  handler: async (ctx, { key }) => {
    const ws = await requireWorkspace(ctx, key);
    const [runs, events] = await Promise.all([
      ctx.db
        .query("runs")
        .withIndex("by_workspace", (q) => q.eq("workspaceId", ws._id))
        .order("desc")
        .take(30),
      ctx.db
        .query("events")
        .withIndex("by_workspace", (q) => q.eq("workspaceId", ws._id))
        .order("desc")
        .take(1000),
    ]);
    return { runs, events };
  },
});

async function resolvePending(
  ctx: MutationCtx,
  event: Doc<"events">,
  status: "approved" | "denied" | "expired" | "blocked",
  note?: string,
) {
  const now = Date.now();
  await ctx.db.patch(event._id, { status, resolvedAt: now });
  const last = await ctx.db
    .query("events")
    .withIndex("by_run", (q) => q.eq("runId", event.runId))
    .order("desc")
    .first();
  const titles = {
    approved: "Approved by reviewer",
    denied: "Denied by reviewer",
    expired: "Approval expired",
    blocked: "Stopped by workspace policy",
  };
  await ctx.db.insert("events", {
    workspaceId: event.workspaceId,
    runId: event.runId,
    seq: last ? last.seq + 1 : 0,
    createdAt: now,
    kind: "review",
    title: titles[status],
    tool: event.tool,
    content:
      note ??
      (status === "approved"
        ? `One simulated ${event.tool} call was approved with its original arguments.`
        : `The ${event.tool} call was not executed.`),
    status: "recorded",
    hash: event.hash,
    sources: event.sources ?? [],
  });
}

export const resolve = mutation({
  args: {
    key: v.string(),
    eventId: v.id("events"),
    approve: v.boolean(),
    hash: v.string(),
  },
  handler: async (ctx, args) => {
    const ws = await requireWorkspace(ctx, args.key);
    const event = await ctx.db.get(args.eventId);
    if (!event || event.workspaceId !== ws._id)
      return fail("Approval request not found.");
    if (event.status !== "pending" || event.decision !== "CONFIRM") {
      return fail("This request is no longer awaiting approval.");
    }
    if (event.hash !== args.hash)
      return fail("The approval does not match this tool call.");
    if (!event.expiresAt || event.expiresAt <= Date.now()) {
      await resolvePending(ctx, event, "expired");
      return { status: "expired" };
    }
    if (args.approve) {
      const violation = controlViolation(ws, event.tool ?? "");
      if (violation || ws.mode === "strict") {
        await resolvePending(
          ctx,
          event,
          "blocked",
          violation?.explanation ?? "Strict mode prevented this action.",
        );
        return { status: "blocked" };
      }
      await resolvePending(ctx, event, "approved");
    } else {
      await resolvePending(ctx, event, "denied");
    }
    await ctx.db.patch(ws._id, { touchedAt: Date.now() });
    return { status: args.approve ? "approved" : "denied" };
  },
});

export const updatePolicy = mutation({
  args: {
    key: v.string(),
    paused: v.optional(v.boolean()),
    mode: v.optional(modeValidator),
    deniedTools: v.optional(v.array(v.string())),
  },
  handler: async (ctx, args) => {
    const ws = await requireWorkspace(ctx, args.key);
    const deniedTools = args.deniedTools
      ? [...new Set(args.deniedTools)]
      : ws.deniedTools;
    if (deniedTools.some((t) => !TOOLS.includes(t))) fail("Unknown tool.");
    const changes = {
      paused: args.paused ?? ws.paused,
      mode: args.mode ?? ws.mode,
      deniedTools,
      touchedAt: Date.now(),
    };
    await ctx.db.patch(ws._id, changes);
    const updated = { ...ws, ...changes };
    const pending = await ctx.db
      .query("events")
      .withIndex("by_workspace_status", (q) =>
        q.eq("workspaceId", ws._id).eq("status", "pending"),
      )
      .take(200);
    for (const event of pending) {
      const violation = controlViolation(updated, event.tool ?? "");
      if (violation || updated.mode === "strict") {
        await resolvePending(
          ctx,
          event,
          "blocked",
          violation?.explanation ?? "Strict mode prevented this action.",
        );
      }
    }
    return null;
  },
});

export const expireInternal = internalMutation({
  args: { eventId: v.id("events") },
  handler: async (ctx, { eventId }) => {
    const event = await ctx.db.get(eventId);
    if (
      event?.status === "pending" &&
      event.expiresAt &&
      event.expiresAt <= Date.now()
    ) {
      await resolvePending(ctx, event, "expired");
    }
    return null;
  },
});

export const createMcpToken = mutation({
  args: { key: v.string() },
  handler: async (ctx, { key }) => {
    const ws = await requireWorkspace(ctx, key);
    const token = randomToken("mcp_");
    await ctx.db.patch(ws._id, {
      mcpHash: await sha256(token),
      touchedAt: Date.now(),
    });
    return { token };
  },
});

export const revokeMcpToken = mutation({
  args: { key: v.string() },
  handler: async (ctx, { key }) => {
    const ws = await requireWorkspace(ctx, key);
    await ctx.db.patch(ws._id, { mcpHash: undefined });
    return null;
  },
});

export const clear = mutation({
  args: { key: v.string() },
  handler: async (ctx, { key }) => {
    const ws = await requireWorkspace(ctx, key);
    // Deleting in one bounded batch is possible because workspaces cap stored runs.
    const runs = await ctx.db
      .query("runs")
      .withIndex("by_workspace", (q) => q.eq("workspaceId", ws._id))
      .take(40);
    for (const run of runs) await deleteRunData(ctx, run._id);
    await ctx.db.patch(ws._id, { touchedAt: Date.now() });
    return null;
  },
});

export async function deleteRunData(
  ctx: MutationCtx,
  runId: Doc<"runs">["_id"],
) {
  const events = await ctx.db
    .query("events")
    .withIndex("by_run", (q) => q.eq("runId", runId))
    .take(300);
  for (const e of events) await ctx.db.delete(e._id);
  const queued = await ctx.db
    .query("queued")
    .withIndex("by_run", (q) => q.eq("runId", runId))
    .take(300);
  for (const q of queued) await ctx.db.delete(q._id);
  await ctx.db.delete(runId);
}

export const cleanup = internalMutation({
  args: {},
  handler: async (ctx) => {
    const cutoff = Date.now() - 48 * 60 * 60 * 1000;
    const old = await ctx.db
      .query("workspaces")
      .withIndex("by_touched", (q) => q.lt("touchedAt", cutoff))
      .take(3);
    for (const ws of old) {
      const runs = await ctx.db
        .query("runs")
        .withIndex("by_workspace", (q) => q.eq("workspaceId", ws._id))
        .take(40);
      for (const run of runs) await deleteRunData(ctx, run._id);
      const lim = await ctx.db
        .query("limits")
        .withIndex("by_key", (q) => q.eq("key", `run:${ws._id}`))
        .unique();
      if (lim) await ctx.db.delete(lim._id);
      await ctx.db.delete(ws._id);
    }
    if (old.length === 3)
      await ctx.scheduler.runAfter(1000, internal.workspaces.cleanup, {});
    return null;
  },
});
