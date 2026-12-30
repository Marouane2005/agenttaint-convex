"use node";

import { ConvexError, v } from "convex/values";
import { action } from "./_generated/server";
import { internal } from "./_generated/api";
import type { Id } from "./_generated/dataModel";
import { customValidator } from "./runs";
import { runInspection } from "../server/workflow";
import { normalizeEvent } from "./model";
import { reportError } from "./monitoring";

export const start = action({
  args: {
    key: v.string(),
    scenario: v.string(),
    custom: v.optional(customValidator),
  },
  handler: async (ctx, args): Promise<{ runId: Id<"runs"> }> => {
    let current: Id<"runs"> | undefined;
    try {
      // The workflow validates this value before creating a run.
      await runInspection(args as any, {
        begin: async (input) => {
          const run = await ctx.runMutation(internal.runs.begin, {
            key: input.key,
            scenario: input.scenario,
          });
          current = run.runId;
          return run;
        },
        evaluate: async (input) => {
          const base = process.env.TAINTLINE_EVALUATOR_URL;
          const secret = process.env.TAINTLINE_SHARED_SECRET;
          if (!base || !secret)
            throw new Error("The inspection service is not configured.");
          const response = await fetch(base, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: "Bearer " + secret,
            },
            body: JSON.stringify(input),
            signal: AbortSignal.timeout(25000),
          });
          const data: any = await response.json().catch(() => ({}));
          if (!response.ok) {
            if (response.status === 400 && typeof data.error === "string")
              throw new ConvexError(data.error);
            throw new Error(
              "The inspection service could not evaluate this run.",
            );
          }
          return data;
        },
        accept: async (runId, result, workflow) => {
          await ctx.runMutation(internal.runs.accept, {
            runId: runId as Id<"runs">,
            title: result.title,
            agent: result.agent,
            task: result.task,
            events: result.events.map(normalizeEvent),
            workflow,
          });
        },
      });
      if (!current)
        throw new Error("Inspection workflow did not create a run.");
      return { runId: current };
    } catch (error: any) {
      const userMessage =
        typeof error?.data === "string"
          ? error.data
          : error?.cause && typeof error.cause?.data === "string"
            ? error.cause.data
            : undefined;
      if (!userMessage) await reportError();
      if (current) {
        await ctx.runMutation(internal.runs.markFailed, {
          runId: current,
          error:
            userMessage ??
            "Inspection failed closed. No tool calls from this run were executed.",
        });
      }
      throw new ConvexError(
        userMessage ?? "Inspection failed closed. Try again in a moment.",
      );
    }
  },
});
