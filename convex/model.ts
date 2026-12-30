import { ConvexError, v } from "convex/values";
import type { MutationCtx, QueryCtx } from "./_generated/server";
import type { Doc, Id } from "./_generated/dataModel";
import { internal } from "./_generated/api";

export const modeValidator = v.union(
  v.literal("standard"),
  v.literal("strict"),
);

export const READ_TOOLS = ["workspace.read", "ticket.read", "web.fetch"];
export const WRITE_TOOLS = [
  "email.send",
  "files.delete",
  "http.post",
  "payments.refund",
];
export const TOOLS = [...READ_TOOLS, ...WRITE_TOOLS];
export const APPROVAL_TTL = 10 * 60 * 1000;

export const eventFields = {
  kind: v.union(v.literal("source"), v.literal("call"), v.literal("review")),
  title: v.string(),
  sourceId: v.optional(v.string()),
  label: v.optional(v.string()),
  origin: v.optional(v.string()),
  content: v.optional(v.string()),
  hash: v.optional(v.string()),
  callIndex: v.optional(v.number()),
  tool: v.optional(v.string()),
  arguments: v.optional(v.record(v.string(), v.string())),
  decision: v.optional(
    v.union(v.literal("ALLOW"), v.literal("BLOCK"), v.literal("CONFIRM")),
  ),
  risk: v.optional(v.string()),
  policy: v.optional(v.string()),
  explanation: v.optional(v.string()),
  provenance: v.optional(v.string()),
  sources: v.optional(v.array(v.string())),
  latency: v.optional(v.number()),
  rpcId: v.optional(v.number()),
};

export type EventData = {
  kind: "source" | "call" | "review";
  title: string;
  sourceId?: string;
  label?: string;
  origin?: string;
  content?: string;
  hash?: string;
  callIndex?: number;
  tool?: string;
  arguments?: Record<string, string>;
  decision?: "ALLOW" | "BLOCK" | "CONFIRM";
  risk?: string;
  policy?: string;
  explanation?: string;
  provenance?: string;
  sources?: string[];
  latency?: number;
  rpcId?: number;
};

export function fail(message: string): never {
  throw new ConvexError(message);
}

export async function sha256(input: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input),
  );
  return Array.from(new Uint8Array(digest), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

export function randomToken(prefix = ""): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return (
    prefix + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
  );
}

export async function requireWorkspace(
  ctx: QueryCtx | MutationCtx,
  key: string,
): Promise<Doc<"workspaces">> {
  if (!/^ws_[a-f0-9]{64}$/.test(key)) return fail("Workspace not found.");
  const keyHash = await sha256(key);
  const ws = await ctx.db
    .query("workspaces")
    .withIndex("by_key", (q) => q.eq("keyHash", keyHash))
    .unique();
  if (!ws) return fail("Workspace not found.");
  return ws;
}

export async function limit(
  ctx: MutationCtx,
  key: string,
  max: number,
  windowMs: number,
): Promise<void> {
  const now = Date.now();
  const row = await ctx.db
    .query("limits")
    .withIndex("by_key", (q) => q.eq("key", key))
    .unique();
  if (!row) {
    await ctx.db.insert("limits", { key, start: now, count: 1 });
    return;
  }
  if (now - row.start >= windowMs) {
    await ctx.db.patch(row._id, { start: now, count: 1 });
    return;
  }
  if (row.count >= max) fail("Too many requests. Wait a moment and try again.");
  await ctx.db.patch(row._id, { count: row.count + 1 });
}

export function controlViolation(
  ws: Doc<"workspaces">,
  tool: string,
): { policy: string; explanation: string } | null {
  if (!TOOLS.includes(tool))
    return {
      policy: "unknown-tool",
      explanation: "This tool is not registered in the workspace.",
    };
  if (ws.deniedTools.includes(tool)) {
    return {
      policy: "workspace-tool-denied",
      explanation: `The workspace policy disables ${tool}.`,
    };
  }
  if (ws.paused && WRITE_TOOLS.includes(tool)) {
    return {
      policy: "workspace-paused",
      explanation: "Write actions are paused in this workspace.",
    };
  }
  return null;
}

export function normalizeEvent(raw: any): EventData {
  if (!raw || typeof raw !== "object")
    throw new Error("Invalid evaluation event.");
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(eventFields)) {
    if (raw[k] !== undefined && raw[k] !== null) out[k] = raw[k];
  }
  if (out.kind !== "source" && out.kind !== "call")
    throw new Error("Invalid evaluation event.");
  if (typeof out.title !== "string" || out.title.length > 200)
    throw new Error("Invalid event title.");
  for (const [k, value] of Object.entries(out)) {
    if (typeof value === "string" && value.length > 4000)
      throw new Error(`Event field ${k} is too long.`);
  }
  if (out.kind === "call") {
    if (typeof out.tool !== "string" || !TOOLS.includes(out.tool))
      throw new Error("Unknown tool.");
    if (!["ALLOW", "BLOCK", "CONFIRM"].includes(String(out.decision)))
      throw new Error("Invalid decision.");
    if (typeof out.hash !== "string" || !/^[a-f0-9]{64}$/.test(out.hash))
      throw new Error("Invalid call hash.");
    if (
      !out.arguments ||
      typeof out.arguments !== "object" ||
      Array.isArray(out.arguments)
    )
      throw new Error("Invalid arguments.");
    const entries = Object.entries(out.arguments as Record<string, unknown>);
    if (
      entries.length > 8 ||
      entries.some(
        ([k, x]) => k.length > 40 || typeof x !== "string" || x.length > 1000,
      )
    ) {
      throw new Error("Invalid arguments.");
    }
  }
  if (
    out.sources !== undefined &&
    (!Array.isArray(out.sources) ||
      out.sources.length > 20 ||
      out.sources.some((x) => typeof x !== "string"))
  ) {
    throw new Error("Invalid provenance.");
  }
  const allowedStrings = [
    "sourceId",
    "label",
    "origin",
    "content",
    "hash",
    "tool",
    "risk",
    "policy",
    "explanation",
    "provenance",
  ];
  for (const k of allowedStrings) {
    if (out[k] !== undefined && typeof out[k] !== "string")
      throw new Error("Invalid event field.");
  }
  for (const k of ["callIndex", "latency", "rpcId"]) {
    if (
      out[k] !== undefined &&
      (typeof out[k] !== "number" || !Number.isFinite(out[k]))
    )
      throw new Error("Invalid event number.");
  }
  return out as EventData;
}

export async function nextSeq(
  ctx: MutationCtx,
  runId: Id<"runs">,
): Promise<number> {
  const last = await ctx.db
    .query("events")
    .withIndex("by_run", (q) => q.eq("runId", runId))
    .order("desc")
    .first();
  return last ? last.seq + 1 : 0;
}

export async function publishEvent(
  ctx: MutationCtx,
  ws: Doc<"workspaces">,
  run: Doc<"runs">,
  data: EventData,
): Promise<Id<"events">> {
  const now = Date.now();
  const event = { ...data };
  let status: Doc<"events">["status"] = "recorded";
  if (event.kind === "call") {
    const violation = controlViolation(ws, event.tool ?? "");
    if (violation) {
      event.decision = "BLOCK";
      event.policy = violation.policy;
      event.explanation = violation.explanation;
    } else if (event.decision === "CONFIRM" && ws.mode === "strict") {
      event.decision = "BLOCK";
      event.policy = "strict-deny-unverified";
      event.explanation = "Strict mode denied this unverified high-risk call.";
    }
    status =
      event.decision === "ALLOW"
        ? "completed"
        : event.decision === "CONFIRM"
          ? "pending"
          : "blocked";
  }
  const id = await ctx.db.insert("events", {
    ...event,
    workspaceId: ws._id,
    runId: run._id,
    seq: await nextSeq(ctx, run._id),
    createdAt: now,
    status,
    ...(status === "pending" ? { expiresAt: now + APPROVAL_TTL } : {}),
  });
  if (status === "pending") {
    await ctx.scheduler.runAfter(
      APPROVAL_TTL,
      internal.workspaces.expireInternal,
      { eventId: id },
    );
  }
  return id;
}
