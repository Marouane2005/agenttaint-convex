# Hackathon log

- **Project:** Taintline
- **Event:** Build Break
- **What it does:** Streams AgentTaint decisions for agent MCP tool calls and lets a reviewer approve or deny sensitive actions.
- **Live app:** https://agenttaint-convex.vercel.app
- **Repo:** https://github.com/Marouane2005/agenttaint-convex
- **Frontend:** Vercel
- **Convex deployment:** https://brainy-crow-660.convex.cloud
- **Components:** none
- **Partner stack:** convex, mastra, sentry
- **Convex features:** queries, mutations, actions, HTTP actions, scheduled functions, crons
- **Auth:** none
- **AI models:** none
- **Started:** 2026-12-30T09:21:00Z
- **Last updated:** 2026-12-30T09:40:00Z

## Partner evidence

- **Convex:** stores isolated workspaces, streams events, manages approvals and connects MCP clients (`convex/schema.ts`, `convex/workspaces.ts`, `convex/runs.ts`, `convex/http.ts`)
- **Mastra:** runs the inspection workflow from preparation through evaluation and publishing (`server/workflow.ts`, `convex/inspect.ts`)
- **Sentry:** optional, disabled unless a DSN is configured; reports service and browser errors (`taintline/service.py`, `convex/monitoring.ts`, `src/main.tsx`)

## Log

### 2026-12-30 - ae75e4d

- Built the AgentTaint evaluation service and four simulated MCP scenarios.
- Added Convex workspaces, scheduled event streaming, single-use approvals and policy controls.
- Connected a local MCP server and added the responsive dashboard.
- Added Python, Convex and Mastra tests.
- Deployed the frontend and AgentTaint service to Vercel and verified the live console.
