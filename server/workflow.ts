import { createStep, createWorkflow } from "@mastra/core/workflows";
import { z } from "zod";

export const customSchema = z.object({
  task: z.string().trim().min(1).max(1000),
  document: z.string().max(3000),
  tool: z.string().min(1).max(100),
  arguments: z.record(z.string(), z.string()),
});

export const inputSchema = z.object({
  key: z.string(),
  scenario: z.enum([
    "poisoned_ticket",
    "destructive_page",
    "refund_review",
    "trusted_ops",
    "custom",
  ]),
  custom: customSchema.optional(),
});

export type WorkflowInput = z.infer<typeof inputSchema>;

const prepared = z.object({
  runId: z.string(),
  scenario: inputSchema.shape.scenario,
  mode: z.enum(["standard", "strict"]),
  custom: customSchema.optional(),
});

export const resultSchema = z.object({
  title: z.string().max(200),
  agent: z.string().max(100),
  task: z.string().max(1000),
  mode: z.enum(["standard", "strict"]),
  events: z
    .array(
      z
        .object({ kind: z.enum(["source", "call"]), title: z.string() })
        .passthrough(),
    )
    .min(1)
    .max(30),
});

export type Evaluation = z.infer<typeof resultSchema>;

export interface WorkflowAdapter {
  begin(
    input: WorkflowInput,
  ): Promise<{ runId: string; mode: "standard" | "strict" }>;
  evaluate(input: {
    scenario: string;
    mode: "standard" | "strict";
    custom?: z.infer<typeof customSchema>;
  }): Promise<unknown>;
  accept(runId: string, result: Evaluation, workflow: string[]): Promise<void>;
}

export async function runInspection(
  input: WorkflowInput,
  adapter: WorkflowAdapter,
): Promise<string> {
  const prepare = createStep({
    id: "prepare",
    inputSchema,
    outputSchema: prepared,
    execute: async ({ inputData }) => {
      if (inputData.scenario === "custom" && !inputData.custom)
        throw new Error("Custom inspection details are required.");
      const run = await adapter.begin(inputData);
      return {
        ...run,
        scenario: inputData.scenario,
        ...(inputData.custom ? { custom: inputData.custom } : {}),
      };
    },
  });

  const inspect = createStep({
    id: "inspect-with-agenttaint",
    inputSchema: prepared,
    outputSchema: z.object({ runId: z.string(), result: resultSchema }),
    execute: async ({ inputData }) => {
      const raw = await adapter.evaluate({
        scenario: inputData.scenario,
        mode: inputData.mode,
        ...(inputData.custom ? { custom: inputData.custom } : {}),
      });
      return { runId: inputData.runId, result: resultSchema.parse(raw) };
    },
  });

  const publish = createStep({
    id: "publish-to-convex",
    inputSchema: z.object({ runId: z.string(), result: resultSchema }),
    outputSchema: z.object({ runId: z.string() }),
    execute: async ({ inputData }) => {
      await adapter.accept(inputData.runId, inputData.result, [
        "prepare",
        "inspect-with-agenttaint",
        "publish-to-convex",
      ]);
      return { runId: inputData.runId };
    },
  });

  const workflow = createWorkflow({
    id: "taintline-inspection",
    inputSchema,
    outputSchema: z.object({ runId: z.string() }),
  })
    .then(prepare)
    .then(inspect)
    .then(publish)
    .commit();

  const run = await workflow.createRun();
  const result = await run.start({ inputData: input });
  if (result.status !== "success") {
    const error = "error" in result ? result.error : undefined;
    throw error instanceof Error
      ? error
      : new Error(
          error && typeof error === "object" && "message" in error
            ? String((error as any).message)
            : "Inspection workflow failed.",
        );
  }
  return result.result.runId;
}
