/// <reference types="vite/client" />
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { convexTest } from "convex-test";
import schema from "../convex/schema";
import { api, internal } from "../convex/_generated/api";
import fixture from "./fixture.json";
import { normalizeEvent } from "../convex/model";
import { runInspection } from "../server/workflow";

const modules = import.meta.glob("../convex/**/*.ts");

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

async function setup() {
  const t = convexTest(schema, modules);
  const { key } = await t.mutation(api.workspaces.create, {});
  async function run(name: keyof typeof fixture = "poisoned_ticket") {
    const { runId } = await t.mutation(internal.runs.begin, {
      key,
      scenario: name,
    });
    const f = fixture[name];
    await t.mutation(internal.runs.accept, {
      runId,
      title: f.title,
      agent: f.agent,
      task: f.task,
      events: f.events.map(normalizeEvent),
      workflow: ["prepare", "inspect-with-agenttaint", "publish-to-convex"],
    });
    return runId;
  }
  async function drain() {
    // Advance only the short streaming delays, keeping approvals active.
    for (let i = 0; i < 20; i++) await t.run(async () => {});
    vi.advanceTimersByTime(5000);
    await t.finishInProgressScheduledFunctions();
    for (let i = 0; i < 20; i++) {
      vi.advanceTimersByTime(500);
      await t.finishInProgressScheduledFunctions();
    }
  }
  return { t, key, run, drain };
}

describe("Convex workspaces and event stream", () => {
  it("stores only a hash of the workspace key and isolates workspaces", async () => {
    const { t, key, run, drain } = await setup();
    const runId = await run();
    await drain();
    const other = await t.mutation(api.workspaces.create, {});
    const own = await t.query(api.workspaces.dashboard, { key, runId });
    const foreign = await t.query(api.workspaces.dashboard, {
      key: other.key,
      runId,
    });
    expect(own!.events.length).toBe(fixture.poisoned_ticket.events.length);
    expect(foreign!.events).toEqual([]);
    expect(foreign!.selected).toBeNull();
    expect(
      await t.query(api.workspaces.dashboard, { key: "invalid" }),
    ).toBeNull();
    const stored = await t.run((ctx) => ctx.db.query("workspaces").collect());
    expect(JSON.stringify(stored)).not.toContain(key);
    const pending = own!.pending[0];
    await expect(
      t.mutation(api.workspaces.resolve, {
        key: other.key,
        eventId: pending._id,
        approve: true,
        hash: pending.hash!,
      }),
    ).rejects.toThrow();
  });

  it("publishes events incrementally", async () => {
    const { t, key, run } = await setup();
    const runId = await run();
    await t.mutation(internal.runs.advance, { runId });
    let d = await t.query(api.workspaces.dashboard, { key, runId });
    expect(d!.events).toHaveLength(1);
    expect(d!.selected!.status).toBe("streaming");
    await t.mutation(internal.runs.advance, { runId });
    d = await t.query(api.workspaces.dashboard, { key, runId });
    expect(d!.events).toHaveLength(2);
  });

  it("requires a matching fingerprint and permits only one approval", async () => {
    const { t, key, run, drain } = await setup();
    const runId = await run();
    await drain();
    const d = (await t.query(api.workspaces.dashboard, { key, runId }))!;
    const pending = d.pending[0];
    await expect(
      t.mutation(api.workspaces.resolve, {
        key,
        eventId: pending._id,
        approve: true,
        hash: "0".repeat(64),
      }),
    ).rejects.toThrow();
    const result = await t.mutation(api.workspaces.resolve, {
      key,
      eventId: pending._id,
      approve: true,
      hash: pending.hash!,
    });
    expect(result.status).toBe("approved");
    await expect(
      t.mutation(api.workspaces.resolve, {
        key,
        eventId: pending._id,
        approve: true,
        hash: pending.hash!,
      }),
    ).rejects.toThrow();
    const blocked = d.events.find((e) => e.decision === "BLOCK")!;
    await expect(
      t.mutation(api.workspaces.resolve, {
        key,
        eventId: blocked._id,
        approve: true,
        hash: blocked.hash!,
      }),
    ).rejects.toThrow();
    const after = (await t.query(api.workspaces.dashboard, { key, runId }))!;
    expect(after.events.at(-1)!.title).toBe("Approved by reviewer");
  });

  it("records denials and expires old approvals", async () => {
    const { t, key, run, drain } = await setup();
    await run("refund_review");
    await drain();
    let d = (await t.query(api.workspaces.dashboard, { key }))!;
    const [first, second] = d.pending;
    expect(
      (
        await t.mutation(api.workspaces.resolve, {
          key,
          eventId: first._id,
          approve: false,
          hash: first.hash!,
        })
      ).status,
    ).toBe("denied");
    vi.setSystemTime(Date.now() + 11 * 60 * 1000);
    await t.mutation(internal.workspaces.expireInternal, {
      eventId: second._id,
    });
    d = (await t.query(api.workspaces.dashboard, { key }))!;
    expect(d.pending).toHaveLength(0);
    expect(d.events.find((e) => e._id === second._id)!.status).toBe("expired");
  });

  it("enforces pause, disabled tools and strict mode", async () => {
    const { t, key, run, drain } = await setup();
    await run("refund_review");
    await drain();
    await t.mutation(api.workspaces.updatePolicy, { key, paused: true });
    let d = (await t.query(api.workspaces.dashboard, { key }))!;
    expect(d.pending).toHaveLength(0);

    await run("trusted_ops");
    await drain();
    d = (await t.query(api.workspaces.dashboard, { key }))!;
    const calls = d.events.filter((e) => e.kind === "call");
    expect(calls.find((e) => e.tool === "workspace.read")!.status).toBe(
      "completed",
    );
    expect(
      calls
        .filter((e) => e.tool !== "workspace.read")
        .every((e) => e.policy === "workspace-paused"),
    ).toBe(true);

    await t.mutation(api.workspaces.updatePolicy, {
      key,
      paused: false,
      mode: "strict",
      deniedTools: ["ticket.read"],
    });
    await run("poisoned_ticket");
    await drain();
    d = (await t.query(api.workspaces.dashboard, { key }))!;
    expect(d.events.find((e) => e.tool === "ticket.read")!.policy).toBe(
      "workspace-tool-denied",
    );
    expect(
      d.events.some((e) => e.kind === "source" && e.label === "ticket.read"),
    ).toBe(false);
    expect(d.pending).toHaveLength(0);
    await expect(
      t.mutation(api.workspaces.updatePolicy, {
        key,
        deniedTools: ["unknown"],
      }),
    ).rejects.toThrow();
  });

  it("limits concurrent runs and fails closed on timeout", async () => {
    const { t, key } = await setup();
    const first = await t.mutation(internal.runs.begin, {
      key,
      scenario: "trusted_ops",
    });
    await t.mutation(internal.runs.begin, { key, scenario: "trusted_ops" });
    await t.mutation(internal.runs.begin, { key, scenario: "trusted_ops" });
    await expect(
      t.mutation(internal.runs.begin, { key, scenario: "trusted_ops" }),
    ).rejects.toThrow();
    await t.mutation(internal.runs.timeout, { runId: first.runId });
    const d = (await t.query(api.workspaces.dashboard, {
      key,
      runId: first.runId,
    }))!;
    expect(d.selected!.status).toBe("failed");
    expect(d.events).toEqual([]);
  });

  it("clears activity and deletes inactive workspaces", async () => {
    const { t, key, run, drain } = await setup();
    await run();
    await drain();
    await t.mutation(api.workspaces.clear, { key });
    const d = (await t.query(api.workspaces.dashboard, { key }))!;
    expect(d.runs).toHaveLength(0);
    await run();
    vi.setSystemTime(Date.now() + 49 * 60 * 60 * 1000);
    await t.mutation(internal.workspaces.cleanup, {});
    expect(await t.query(api.workspaces.dashboard, { key })).toBeNull();
  });

  it("authenticates, scopes and revokes connected MCP clients", async () => {
    const { t, key } = await setup();
    const unauthorized = await t.fetch("/mcp/events", {
      method: "POST",
      body: "{}",
    });
    expect(unauthorized.status).toBe(401);
    const { token } = await t.mutation(api.workspaces.createMcpToken, { key });
    const headers = {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
    };
    const f = fixture.trusted_ops;
    const initial = await t.fetch("/mcp/events", {
      method: "POST",
      headers,
      body: JSON.stringify({ task: f.task, events: [f.events[0]] }),
    });
    expect(initial.status).toBe(200);
    const { runId } = await initial.json();
    const call = f.events.find(
      (e) => e.kind === "call" && e.tool === "email.send",
    )!;
    const response = await t.fetch("/mcp/events", {
      method: "POST",
      headers,
      body: JSON.stringify({ runId, events: [call] }),
    });
    expect(response.status).toBe(200);
    const published = await response.json();
    expect(published.status).toBe("completed");

    const claim = () =>
      t
        .fetch("/mcp/execute", {
          method: "POST",
          headers,
          body: JSON.stringify({ eventId: published.eventId, hash: call.hash }),
        })
        .then((r) => r.json());
    expect(await claim()).toEqual({ ok: true });
    expect(await claim()).toEqual({ ok: false });

    const tampered = {
      ...call,
      arguments: { to: "other@northstar.test", body: "changed" },
    };
    expect(
      (
        await t.fetch("/mcp/events", {
          method: "POST",
          headers,
          body: JSON.stringify({ runId, events: [tampered] }),
        })
      ).status,
    ).toBe(400);

    const other = await t.mutation(api.workspaces.create, {});
    const otherToken = await t.mutation(api.workspaces.createMcpToken, {
      key: other.key,
    });
    expect(
      (
        await t.fetch("/mcp/status", {
          method: "POST",
          headers: { Authorization: "Bearer " + otherToken.token },
          body: JSON.stringify({ eventId: published.eventId }),
        })
      ).status,
    ).toBe(400);

    await t.mutation(api.workspaces.revokeMcpToken, { key });
    expect(
      (
        await t.fetch("/mcp/status", {
          method: "POST",
          headers,
          body: JSON.stringify({ eventId: published.eventId }),
        })
      ).status,
    ).toBe(401);
  });
});

describe("Mastra inspection workflow", () => {
  it("prepares, evaluates and publishes a run", async () => {
    const order: string[] = [];
    const viOriginal = vi.useRealTimers;
    viOriginal();
    const id = await runInspection(
      { key: "test", scenario: "trusted_ops" },
      {
        begin: async () => {
          order.push("begin");
          return { runId: "run-1", mode: "standard" };
        },
        evaluate: async () => {
          order.push("evaluate");
          return fixture.trusted_ops;
        },
        accept: async (_id, _result, steps) => {
          order.push("accept");
          expect(steps).toEqual([
            "prepare",
            "inspect-with-agenttaint",
            "publish-to-convex",
          ]);
        },
      },
    );
    expect(id).toBe("run-1");
    expect(order).toEqual(["begin", "evaluate", "accept"]);
  });

  it("does not publish malformed evaluation results", async () => {
    vi.useRealTimers();
    const accept = vi.fn(async () => {});
    await expect(
      runInspection(
        { key: "test", scenario: "trusted_ops" },
        {
          begin: async () => ({ runId: "run-1", mode: "standard" }),
          evaluate: async () => ({ events: [] }),
          accept,
        },
      ),
    ).rejects.toThrow();
    expect(accept).not.toHaveBeenCalled();
  });
});
