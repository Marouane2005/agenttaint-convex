import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";
import { eventFields } from "./model";

export default defineSchema({
  workspaces: defineTable({
    keyHash: v.string(),
    mcpHash: v.optional(v.string()),
    createdAt: v.number(),
    touchedAt: v.number(),
    paused: v.boolean(),
    mode: v.union(v.literal("standard"), v.literal("strict")),
    deniedTools: v.array(v.string()),
  })
    .index("by_key", ["keyHash"])
    .index("by_mcp", ["mcpHash"])
    .index("by_touched", ["touchedAt"]),

  runs: defineTable({
    workspaceId: v.id("workspaces"),
    scenario: v.string(),
    title: v.string(),
    agent: v.string(),
    task: v.string(),
    mode: v.union(v.literal("standard"), v.literal("strict")),
    origin: v.union(v.literal("console"), v.literal("mcp")),
    status: v.union(
      v.literal("evaluating"),
      v.literal("streaming"),
      v.literal("completed"),
      v.literal("failed"),
    ),
    createdAt: v.number(),
    error: v.optional(v.string()),
    workflow: v.array(v.string()),
  }).index("by_workspace", ["workspaceId"]),

  events: defineTable({
    ...eventFields,
    workspaceId: v.id("workspaces"),
    runId: v.id("runs"),
    seq: v.number(),
    createdAt: v.number(),
    status: v.union(
      v.literal("recorded"),
      v.literal("completed"),
      v.literal("blocked"),
      v.literal("pending"),
      v.literal("approved"),
      v.literal("denied"),
      v.literal("expired"),
    ),
    expiresAt: v.optional(v.number()),
    resolvedAt: v.optional(v.number()),
    consumed: v.optional(v.boolean()),
  })
    .index("by_workspace", ["workspaceId"])
    .index("by_run", ["runId", "seq"])
    .index("by_workspace_status", ["workspaceId", "status"]),

  queued: defineTable({
    workspaceId: v.id("workspaces"),
    runId: v.id("runs"),
    seq: v.number(),
    data: v.object(eventFields),
  })
    .index("by_run", ["runId", "seq"])
    .index("by_workspace", ["workspaceId"]),

  limits: defineTable({
    key: v.string(),
    start: v.number(),
    count: v.number(),
  }).index("by_key", ["key"]),
});
