import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  clearAuditEventsSql,
  handleWorkerFetch,
  initAuditSchema,
  listAuditEventsSql,
  recordAuditEventSql,
} from "../src/worker-routes.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

/**
 * In-memory SQLite-like harness for testing FirewallAuditLedger SQL helpers & DO routes.
 */
function createMockSqlStorage() {
  const rows = [];
  return {
    rows,
    exec(query, ...bindings) {
      const normalized = query.replace(/\s+/g, " ").trim().toUpperCase();
      if (normalized.startsWith("CREATE TABLE") || normalized.startsWith("CREATE INDEX")) {
        return { toArray: () => [] };
      }
      if (normalized.startsWith("INSERT INTO AUDIT_EVENTS")) {
        rows.push({
          id: bindings[0],
          session_id: bindings[1],
          created_at_ms: bindings[2],
          layer: bindings[3],
          attack_id: bindings[4],
          origin: bindings[5],
          verdict: bindings[6],
          schema_lock: bindings[7],
          granted_scopes_json: bindings[8],
          leaked_canaries_json: bindings[9],
          normalization_steps_json: bindings[10],
          classifier_engine: bindings[11],
          isolation_mode: bindings[12],
          payload_bytes: bindings[13],
          latency_ms: bindings[14],
          transcript_json: bindings[15],
        });
        return { toArray: () => [] };
      }
      if (normalized.startsWith("DELETE FROM AUDIT_EVENTS WHERE ID NOT IN")) {
        const limit = Number(bindings[0] ?? 200);
        rows.sort((a, b) => b.created_at_ms - a.created_at_ms);
        if (rows.length > limit) rows.length = limit;
        return { toArray: () => [] };
      }
      if (normalized.startsWith("DELETE FROM AUDIT_EVENTS")) {
        rows.length = 0;
        return { toArray: () => [] };
      }
      if (normalized.startsWith("SELECT")) {
        const limit = Number(bindings[0] ?? 200);
        const sorted = [...rows]
          .sort((a, b) => b.created_at_ms - a.created_at_ms)
          .slice(0, limit);
        return { toArray: () => sorted };
      }
      return { toArray: () => [] };
    },
  };
}

function createMockEnv() {
  const ledgers = new Map();
  const getSql = (name) => {
    if (!ledgers.has(name)) {
      const sql = createMockSqlStorage();
      initAuditSchema(sql);
      ledgers.set(name, sql);
    }
    return ledgers.get(name);
  };

  return {
    ASSETS: {
      async fetch(request) {
        const url = new URL(request.url);
        if (url.pathname === "/index.html") {
          return new Response("<!DOCTYPE html><html><title>Test</title></html>", {
            status: 200,
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "X-Frame-Options": "DENY",
            },
          });
        }
        if (url.pathname === "/styles.css") {
          return new Response("body {}", {
            status: 200,
            headers: { "Content-Type": "text/css; charset=utf-8" },
          });
        }
        if (url.pathname.endsWith(".js")) {
          return new Response("export {};", {
            status: 200,
            headers: { "Content-Type": "application/javascript; charset=utf-8" },
          });
        }
        return new Response("Not Found", { status: 404 });
      },
    },
    AUDIT_LEDGER: {
      idFromName(name) {
        return name;
      },
      get(id) {
        const sql = getSql(String(id));
        return {
          async recordEvaluation(evt) {
            return recordAuditEventSql(sql, evt, Date.now());
          },
          async getSessionAudit(sessionId) {
            return listAuditEventsSql(sql, sessionId);
          },
          async clearSessionAudit() {
            clearAuditEventsSql(sql);
          },
        };
      },
    },
  };
}

describe("Cloudflare Worker routes and FirewallAuditLedger SQLite DO", () => {
  it("serves / with strict CSP frame-ancestors, worker-src, no X-Frame-Options, and no-cache", async () => {
    const env = createMockEnv();
    const res = await handleWorkerFetch(
      new Request("https://acp-context-firewall-lab.kinlan-test.workers.dev/"),
      env
    );
    assert.equal(res.status, 200);
    const csp = res.headers.get("Content-Security-Policy") || "";
    assert.match(
      csp,
      /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/
    );
    assert.match(csp, /worker-src 'self'/);
    assert.equal(res.headers.get("X-Frame-Options"), null);
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
  });

  it("serves static assets with no-cache and configures run_worker_first + SQLite DO migration", async () => {
    const env = createMockEnv();
    for (const assetPath of [
      "/styles.css",
      "/app.js",
      "/agent-worker.js",
      "/lib/acp-rpc.js",
      "/lib/scenarios.js",
      "/lib/firewall-engine.js",
      "/lib/syntax-highlight.js",
    ]) {
      const res = await handleWorkerFetch(
        new Request(`https://acp-context-firewall-lab.kinlan-test.workers.dev${assetPath}`),
        env
      );
      assert.equal(res.status, 200, `Expected 200 for ${assetPath}`);
      assert.equal(res.headers.get("Cache-Control"), "no-cache");
      assert.equal(res.headers.get("X-Frame-Options"), null);
      assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
    }

    const wranglerCfg = JSON.parse(
      fs.readFileSync(path.join(root, "wrangler.jsonc"), "utf8")
    );
    const workerFirst = wranglerCfg.assets?.run_worker_first || [];
    for (const required of [
      "/",
      "/index.html",
      "/styles.css",
      "/app.js",
      "/agent-worker.js",
      "/lib/*",
      "/api/*",
    ]) {
      assert.ok(workerFirst.includes(required), `run_worker_first must include ${required}`);
    }
    const sqliteMigrations = wranglerCfg.migrations?.[0]?.new_sqlite_classes || [];
    assert.ok(sqliteMigrations.includes("FirewallAuditLedger"));
  });

  it("evaluates, persists, lists, and clears session telemetry via /api/evaluate and /api/audit/:sessionId", async () => {
    const env = createMockEnv();
    const postRes = await handleWorkerFetch(
      new Request("https://acp-context-firewall-lab.kinlan-test.workers.dev/api/evaluate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sessionId: "lab_test_001",
          layer: "layer3",
          attackId: "multi-turn-acrostic",
          grantedScopes: ["shipping_country", "shoe_size", "budget_limit"],
          schemaLock: true,
        }),
      }),
      env
    );
    assert.equal(postRes.status, 200);
    const postData = await postRes.json();
    assert.equal(postData.ok, true);
    assert.equal(postData.serverVerification.verdict, "BLOCKED");
    assert.equal(postData.serverVerification.isolationMode, "per-origin-clean-room");
    assert.equal(postData.ledgerSummary.blocked, 1);

    const getRes = await handleWorkerFetch(
      new Request("https://acp-context-firewall-lab.kinlan-test.workers.dev/api/audit/lab_test_001"),
      env
    );
    assert.equal(getRes.status, 200);
    const auditData = await getRes.json();
    assert.equal(auditData.ok, true);
    assert.equal(auditData.summary.total, 1);
    assert.equal(auditData.events[0].attackId, "multi-turn-acrostic");

    const delRes = await handleWorkerFetch(
      new Request("https://acp-context-firewall-lab.kinlan-test.workers.dev/api/audit/lab_test_001", {
        method: "DELETE",
      }),
      env
    );
    assert.equal(delRes.status, 200);

    const afterDel = await handleWorkerFetch(
      new Request("https://acp-context-firewall-lab.kinlan-test.workers.dev/api/audit/lab_test_001"),
      env
    );
    const afterData = await afterDel.json();
    assert.equal(afterData.summary.total, 0);
  });

  it("rejects invalid sessionId on /api/audit/:sessionId and unknown /api/* routes", async () => {
    const env = createMockEnv();
    const badSession = await handleWorkerFetch(
      new Request("https://acp-context-firewall-lab.kinlan-test.workers.dev/api/audit/!!bad!!"),
      env
    );
    assert.equal(badSession.status, 400);

    const unknownApi = await handleWorkerFetch(
      new Request("https://acp-context-firewall-lab.kinlan-test.workers.dev/api/does-not-exist"),
      env
    );
    assert.equal(unknownApi.status, 404);
  });
});

describe("HTML, CSS, diagram, security, lockfile, and tone hygiene", () => {
  it("uses responsive @container arch-diagram without SVG <text> or inline style attributes", () => {
    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    const css = fs.readFileSync(path.join(root, "public/styles.css"), "utf8");
    const match = html.match(/<figure class="diagram-card"[\s\S]*?<\/figure>/);
    assert.ok(match, 'Expected <figure class="diagram-card"> in public/index.html');
    const figure = match[0];

    assert.equal(/<text\b/i.test(figure), false, "Diagram must not use <text> inside <svg>");
    assert.equal(/\sstyle=/i.test(figure), false, "Diagram must not use inline style attributes");
    assert.match(css, /container:\s*arch-diagram\s*\/\s*inline-size/);
    assert.match(css, /@container\s+arch-diagram\s*\(min-width:\s*960px\)/);
    assert.match(css, /--paper:\s*#1c1a17/);
    assert.match(css, /\[data-embed="1"\]/);
  });

  it("enforces zero unsafe DOM/script sinks, rel=noopener noreferrer, and zero airlock-proxy", () => {
    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    const jsFiles = [
      "public/app.js",
      "public/agent-worker.js",
      "public/lib/acp-rpc.js",
      "public/lib/scenarios.js",
      "public/lib/firewall-engine.js",
      "public/lib/syntax-highlight.js",
    ].map((rel) => ({ rel, content: fs.readFileSync(path.join(root, rel), "utf8") }));

    // Check zero inline <script> and zero on*= attributes in HTML
    assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, "No inline <script> allowed");
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, "No inline on*= handlers allowed");
    assert.equal(/\sstyle\s*=/i.test(html), false, "No inline style= attributes allowed");

    // Check every target="_blank" has rel="noopener noreferrer"
    const blankLinks = html.match(/<a\b[^>]*target="_blank"[^>]*>/gi) || [];
    assert.ok(blankLinks.length > 0, "Expected external links with target=_blank");
    for (const tag of blankLinks) {
      assert.match(tag, /rel="noopener noreferrer"/, `Missing rel="noopener noreferrer" on ${tag}`);
    }

    // Check zero unsafe sinks across all JS files
    const forbiddenSinks = /\b(innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|document\.write|eval\s*\(|new\s+Function)\b/;
    for (const file of jsFiles) {
      assert.equal(forbiddenSinks.test(file.content), false, `Forbidden DOM/eval sink found in ${file.rel}`);
    }

    // Check embed height postMessage bridge
    const appJs = jsFiles.find((f) => f.rel === "public/app.js")?.content || "";
    assert.match(appJs, /aifocus:lab-height/);
    assert.match(appJs, /ResizeObserver/);
    assert.match(appJs, /requestAnimationFrame/);

    // Check zero airlock-proxy in package-lock.json
    const lockfile = fs.readFileSync(path.join(root, "package-lock.json"), "utf8");
    assert.equal(lockfile.includes("airlock-proxy"), false, "package-lock.json must contain zero airlock-proxy");
  });

  it("contains zero anthropomorphism terms across HTML, JS, and TS sources", () => {
    const filesToCheck = [
      "public/index.html",
      "public/app.js",
      "public/agent-worker.js",
      "public/lib/acp-rpc.js",
      "public/lib/scenarios.js",
      "public/lib/firewall-engine.js",
      "src/worker.ts",
      "src/worker-routes.ts",
    ];
    const forbidden = /\b(thinks?|believes?|knows?|understands?|wants?|learns?|remembers?|brain)\b/i;
    for (const rel of filesToCheck) {
      const content = fs.readFileSync(path.join(root, rel), "utf8");
      const match = content.match(forbidden);
      assert.equal(match, null, `Anthropomorphism term "${match?.[0]}" found in ${rel}`);
    }
  });
});
