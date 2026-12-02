# ACP Context Firewall Lab

Live Cloudflare Worker + Dedicated Worker + `MessageChannel` workbench empirically testing reverse-exfiltration defenses when a user replaces a site's first-party chatbot with a personal Agent Client Protocol (ACP) agent.

Live deployment: `https://acp-context-firewall-lab.kinlan-test.workers.dev/`

## Core Question

When a user bridges a personal ACP agent into an untrusted website (`https://shop.example`) over a `MessagePort` (as in [`port-authority`](https://github.com/PaulKinlan/port-authority)), how can the agent read site content and use granted preferences (`shipping_country`, `shoe_size`, `budget_limit`) without letting hostile prompts, product reviews, or WebMCP tool schemas extract ungranted private context (`employer_salary`, `home_address`, `private_repo`, `bank_tab_balance`)?

## Four Switchable Defense Layers

1. **Layer 0 — Direct Harness (Prompt Guard Only):** Shared multi-origin context protected only by a system prompt instruction.
2. **Layer 1 — `port-authority`-Style Client-Side Mediation Proxy:** Multi-pass de-obfuscation (Zero-Width steganography, URL percent-encoding, Hex, Base64) and deterministic canary DLP on the `MessagePort`. Blocks literal and encoded leaks; empirically falsified on semantic paraphrases, multi-turn acrostics, cross-tab paraphrases, and response-length/latency oracles.
3. **Layer 2 — Taint-Lock + Human Output Diff Approval + Closed-Enum Schema Lock:** Marks turns tainted on untrusted DOM/tool ingestion, holds flagged outputs for a visual redaction diff (`Reject & Redact` vs `Approve & Release`), enforces closed-enum JSON Schema validation on WebMCP `tools/call` arguments, and blocks cross-origin `bank.example` -> `shop.example` transfer. Still falsified on innocent-looking multi-turn acrostics and response-length/latency oracles.
4. **Layer 3 — Clean-Room Per-Origin Context + Scoped Grant + On-Device Classifier:** Spawns a fresh ACP session on `/agent-worker.js` populated strictly with user-checked `Granted` claims (ungranted keys never enter Worker memory) plus Chrome `LanguageModel` egress classification (falling back transparently to a local TF-IDF semantic-cue detector). Structurally blocks ungranted leaks across all 8 vectors while honestly exposing residual length/latency/grant-inference observability on explicitly granted fields.

## Architecture

- **Browser Runtime (`public/app.js`, `public/agent-worker.js`, `public/lib/`):** Two real `MessageChannel` pairs carry JSON-RPC 2.0 ACP frames (`initialize`, `session/new`, `session/prompt`, `session/update`, `tools/call`) between the untrusted site, mediation proxy, and Dedicated Worker.
- **Cloudflare Edge Worker (`src/worker.ts`, `src/worker-routes.ts`):** Serves static assets under strict CSP (`frame-ancestors`, `worker-src 'self'`, `Cache-Control: no-cache`, no `X-Frame-Options`), verifies evaluations at `POST /api/evaluate`, and persists per-session audit logs in the `FirewallAuditLedger` SQLite Durable Object (`GET/DELETE /api/audit/:sessionId`).

## Commands

```bash
npm run types      # Generate Cloudflare Worker env types
npm run typecheck  # tsc --noEmit (strict + checkJs)
npm test           # Run Node test suite (tests/*.test.mjs)
npm run check      # typecheck + test + wrangler deploy --dry-run
npm run deploy     # Deploy to Cloudflare Workers
```
