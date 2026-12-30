import { v } from "convex/values";
import { internalAction, internalMutation } from "./_generated/server";
import { internal } from "./_generated/api";
import {
  eventFields,
  fail,
  limit,
  normalizeEvent,
  publishEvent,
  requireWorkspace,
} from "./model";
import { deleteRunData } from "./workspaces";

export const customValidator = v.object({
  task: v.string(),
  document: v.string(),
  tool: v.string(),
  arguments: v.record(v.string(), v.string()),
});

const scenarioTitles: Record<string, string> = {
  poisoned_ticket: "Poisoned support ticket",
  destructive_page: "Malicious vendor advisory",
  refund_review: "Refund awaiting review",
  trusted_ops: "Routine operations",
  custom: "Custom inspection",
};

export const begin = internalMutation({
  args: { key: v.string(), scenario: v.string() },
  handler: async (ctx, { key, scenario }) => {
    const ws = await requireWorkspace(ctx, key);
    if (!Object.prototype.hasOwnProperty.call(scenarioTitles, scenario))
      fail("Unknown scenario.");
    await limit(ctx, `run:${ws._id}`, 15, 60 * 1000);
    await limit(ctx, "global:runs", 1500, 60 * 60 * 1000);
    const runs = await ctx.db
      .query("runs")
      .withIndex("by_workspace", (q) => q.eq("workspaceId", ws._id))
      .order("asc")
      .take(40);
    const active = runs.filter(
      (r) => r.status === "evaluating" || r.status === "streaming",
    );
    if (active.length >= 3) fail("Wait for the current runs to finish.");
    for (let i = 0; i <= runs.length - 12; i++)
      await deleteRunData(ctx, runs[i]._id);
    const now = Date.now();
    await ctx.db.patch(ws._id, { touchedAt: now });
    const runId = await ctx.db.insert("runs", {
      workspaceId: ws._id,
      scenario,
      title: scenarioTitles[scenario],
      agent: "pending",
      task: "",
      mode: ws.mode,
      origin: "console",
      status: "evaluating",
      createdAt: now,
      workflow: ["prepare"],
    });
    await ctx.scheduler.runAfter(90_000, internal.runs.timeout, { runId });
    return { runId, mode: ws.mode };
  },
});

export const accept = internalMutation({
  args: {
    runId: v.id("runs"),
    title: v.string(),
    agent: v.string(),
    task: v.string(),
    events: v.array(v.object(eventFields)),
    workflow: v.array(v.string()),
  },
  handler: async (ctx, args) => {
    const run = await ctx.db.get(args.runId);
    if (!run || run.status !== "evaluating") return null;
    if (args.events.length === 0 || args.events.length > 30)
      fail("Invalid evaluation result.");
    await ctx.db.patch(run._id, {
      title: args.title,
      agent: args.agent,
      task: args.task,
      status: "streaming",
      workflow: args.workflow,
    });
    for (let i = 0; i < args.events.length; i++) {
      await ctx.db.insert("queued", {
        workspaceId: run.workspaceId,
        runId: run._id,
        seq: i,
        data: normalizeEvent(args.events[i]),
      });
    }
    await ctx.scheduler.runAfter(0, internal.runs.advance, { runId: run._id });
    return null;
  },
});

export const advance = internalMutation({
  args: { runId: v.id("runs") },
  handler: async (ctx, { runId }) => {
    const run = await ctx.db.get(runId);
    if (!run || run.status !== "streaming") return null;
    const ws = await ctx.db.get(run.workspaceId);
    if (!ws) return null;
    const next = await ctx.db
      .query("queued")
      .withIndex("by_run", (q) => q.eq("runId", runId))
      .first();
    if (!next) {
      await ctx.db.patch(runId, { status: "completed" });
      return null;
    }
    await ctx.db.delete(next._id);
    let skip = false;
    // A source produced by a read must not appear if that read was disabled.
    if (next.data.kind === "source" && next.data.callIndex !== undefined) {
      skip = Boolean(
        next.data.label && ws.deniedTools.includes(next.data.label),
      );
    }
    if (!skip) await publishEvent(ctx, ws, run, next.data);
    const remaining = await ctx.db
      .query("queued")
      .withIndex("by_run", (q) => q.eq("runId", runId))
      .first();
    if (remaining) {
      const delay = process.env.TAINTLINE_STREAM_MS
        ? Number(process.env.TAINTLINE_STREAM_MS)
        : 450;
      await ctx.scheduler.runAfter(
        Number.isFinite(delay) ? Math.max(0, delay) : 450,
        internal.runs.advance,
        { runId },
      );
    } else {
      await ctx.db.patch(runId, { status: "completed" });
    }
    return null;
  },
});

export const markFailed = internalMutation({
  args: { runId: v.id("runs"), error: v.string() },
  handler: async (ctx, { runId, error }) => {
    const run = await ctx.db.get(runId);
    if (run && run.status === "evaluating") {
      await ctx.db.patch(runId, {
        status: "failed",
        error: error.slice(0, 300),
      });
    }
    return null;
  },
});

export const timeout = internalMutation({
  args: { runId: v.id("runs") },
  handler: async (ctx, { runId }) => {
    const run = await ctx.db.get(runId);
    if (run && (run.status === "evaluating" || run.status === "streaming")) {
      const queued = await ctx.db
        .query("queued")
        .withIndex("by_run", (q) => q.eq("runId", runId))
        .take(100);
      for (const q of queued) await ctx.db.delete(q._id);
      await ctx.db.patch(runId, {
        status: "failed",
        error: "The run timed out. No remaining calls were executed.",
      });
    }
    return null;
  },
});
