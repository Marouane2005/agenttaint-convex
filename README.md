# Taintline

The full AgentTaint kernel behind this entry is available in [AgentTaint v2](https://github.com/Marouane2005/AgentTaint/tree/v2).

**Live app:** https://agenttaint-convex.vercel.app

Taintline is a real-time security and approval console for AI agents. It shows where an agent's information came from, what the agent tried to do, and whether [AgentTaint](https://github.com/Marouane2005/AgentTaint) allowed, blocked or held each MCP tool call.

Built for Week 3 of [Build Break](https://buildbreak.sh/) by Convex.

## Problem

AI agents read support tickets, web pages and documents through MCP tools, then use other tools to send email, move money or delete files. A single poisoned document can persuade an agent to leak data or destroy something. Operators need to see that influence as it happens and review actions that are neither clearly safe nor clearly malicious.

## How it uses AgentTaint

[AgentTaint](https://github.com/Marouane2005/AgentTaint) is an open-source security firewall for AI agents with **2,000+ PyPI downloads**. The evaluation service installs it with \`pip install agenttaint\`.

For each run, \`taintline/engine.py\` creates an isolated AgentTaint \`SecurityGateway\` session:

1. The user's request is recorded as a trusted source.
2. Read-only MCP tools retrieve internal and external content. AgentTaint labels each result as trusted or untrusted.
3. Every proposed call is checked against AgentTaint's provenance policy.
4. Untrusted influence blocks a sensitive call. Unverified sensitive calls wait for human approval. Explicitly requested destinations are allowed.
5. The service returns the original policy identifier, decision explanation and linked provenance sources.

The four built-in scenarios use deterministic scripts so the same situation can be reproduced without an LLM key. You can also provide your own request, external document and proposed tool call. All emails, file deletions, HTTP posts and refunds are simulated.

## How it uses Convex

- **Queries and subscriptions:** the React console subscribes to workspace activity, so every browser sharing a workspace updates immediately.
- **Mutations:** approvals, denials and policy changes are transactional. An approval is single-use and must match the fingerprint of the tool and its arguments. Blocked calls cannot be approved.
- **Actions:** Convex runs a Mastra workflow that prepares a run, calls the AgentTaint service and stores the result.
- **Scheduled functions:** events are published one at a time, and unanswered approvals expire after ten minutes.
- **HTTP actions:** a connected MCP server publishes its decisions using a revocable workspace-specific token.
- **Cron jobs:** inactive workspaces are deleted after 48 hours.

Each browser gets a separate workspace without signing in. Convex stores only a hash of the workspace key. Use **Share** to open the same workspace elsewhere; anyone with that link can control the workspace.

## Architecture

\`\`\`text
React console (Vercel)
   |  start run                               ^
   v                                          |  live subscriptions
Convex action ---- Mastra workflow            |
   |                                          |
   v                                          |
AgentTaint evaluation service (Vercel)        |
   |  MCP JSON-RPC -> simulated tools         |
   v                                          |
Convex mutations -> scheduled publishing -----+--> browser

Local MCP client -> Taintline MCP server -> Convex HTTP actions
\`\`\`

| Path | Purpose |
| --- | --- |
| \`convex/\` | Database schema, queries, mutations, actions, HTTP endpoints and cron jobs |
| \`server/workflow.ts\` | Mastra workflow that orchestrates each inspection |
| \`taintline/\` | AgentTaint integration and simulated MCP server |
| \`api/evaluate.py\` | Authenticated Python function for Vercel |
| \`src/\` | React dashboard |
| \`tests/\` | Python, Convex and Mastra tests |

## Features

- Four scenarios covering prompt injection, destructive actions, human review and routine operations.
- Custom inspection of email, file deletion, HTTP and refund calls.
- Provenance inspector linking each decision to its data sources.
- Approval inbox with single-use, expiring approvals.
- Workspace-wide pause, standard and strict modes, and per-tool switches.
- Searchable audit log with JSON export.
- Optional connection from a local MCP client.
- Optional Sentry error reporting.

## Quickstart

Requirements: Node.js 22 or newer, pnpm 10, and Python 3.12 or 3.13.

\`\`\`bash
git clone https://github.com/Marouane2005/agenttaint-convex.git
cd agenttaint-convex
pnpm install
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
\`\`\`

Start a local Convex backend. No account is needed:

\`\`\`bash
pnpm exec convex dev
\`\`\`

Leave it running. In a second terminal, activate the same Python environment and configure the two services:

\`\`\`bash
python scripts/setup_local.py
python scripts/setup_local.py --serve
\`\`\`

In a third terminal, start the dashboard:

\`\`\`bash
pnpm dev
\`\`\`

Open the address printed by Vite, usually http://127.0.0.1:5173.

### Connect an MCP client

1. Open **Connect MCP** in the dashboard and create a connection token.
2. Run \`python -m taintline.mcp_server\` from the repository root using the activated Python environment, or add the generated configuration to an MCP client.
3. Call a tool. The session appears in the dashboard.

Set \`TAINTLINE_TASK\` to the user's actual request before starting the server. This value is the trusted request and cannot be changed by the MCP client. Keep connection tokens private.

## Tests

\`\`\`bash
pnpm test
.venv/bin/python -m pytest -q tests
pnpm run build
\`\`\`

## Deployment

The frontend and the AgentTaint service can run together on Vercel.

1. Create a free Convex deployment and push the backend with \`pnpm exec convex deploy\`.
2. Set \`TAINTLINE_SHARED_SECRET\` to a long random value on both Convex and Vercel.
3. Set \`TAINTLINE_EVALUATOR_URL\` on Convex to \`https://<your-site>/api/evaluate\`.
4. Set \`VITE_CONVEX_URL\` and \`VITE_CONVEX_SITE_URL\` on Vercel to the deployment's \`.convex.cloud\` and \`.convex.site\` URLs.
5. Deploy the repository to Vercel.

To report errors to Sentry, optionally set \`SENTRY_DSN\` on Convex and Vercel and \`VITE_SENTRY_DSN\` on Vercel, then rebuild. Sentry is disabled when these variables are absent. See \`.env.example\`.

## Limits

The public console is a sandbox. Each workspace keeps its twelve most recent runs. Do not enter confidential data.

## License

[MIT](LICENSE)
