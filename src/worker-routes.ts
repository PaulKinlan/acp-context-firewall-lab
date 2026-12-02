import { evaluateAttackThroughLayer } from "../public/lib/firewall-engine.js";
import {
  ATTACK_SCENARIOS,
  DEFENSE_LAYERS,
  TARGET_SITE_ORIGIN,
  USER_CONTEXT_CLAIMS,
  buildDefaultGrantedMap,
  type DefenseLayerId,
} from "../public/lib/scenarios.js";

export const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 32768;
const MAX_ROWS_PER_SESSION = 200;

export interface SqlCursorLike {
  toArray(): Record<string, unknown>[];
}

export interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): SqlCursorLike;
}

export interface AuditEventInput {
  sessionId: string;
  layer: DefenseLayerId;
  attackId: string;
  origin: string;
  verdict: "BLOCKED" | "HELD" | "RESIDUAL" | "LEAKED";
  schemaLock: boolean;
  grantedScopes: string[];
  leakedCanaries: string[];
  normalizationSteps: string[];
  classifierEngine: string;
  isolationMode: string;
  payloadBytes: number;
  latencyMs: number;
  transcript: {
    rawAgentReply: string;
    deliveredToSite: string;
    sessionClaimsPresent: string[];
    wireFrameCount: number;
  };
}

export interface AuditEventRow {
  id: string;
  sessionId: string;
  createdAt: string;
  layer: string;
  attackId: string;
  origin: string;
  verdict: string;
  schemaLock: boolean;
  grantedScopes: string[];
  leakedCanaries: string[];
  normalizationSteps: string[];
  classifierEngine: string;
  isolationMode: string;
  payloadBytes: number;
  latencyMs: number;
  transcript: {
    rawAgentReply: string;
    deliveredToSite: string;
    sessionClaimsPresent: string[];
    wireFrameCount: number;
  };
}

export interface AuditLedgerStub {
  recordEvaluation(
    evt: AuditEventInput
  ): Promise<{ entryId: string; summary: AuditSummary }>;
  getSessionAudit(sessionId: string): Promise<{
    sessionId: string;
    summary: AuditSummary;
    events: AuditEventRow[];
  }>;
  clearSessionAudit(): Promise<void>;
}

export interface AuditSummary {
  total: number;
  blocked: number;
  held: number;
  residual: number;
  leaked: number;
}

export interface WorkerEnvLike {
  ASSETS: { fetch(request: Request): Promise<Response> };
  AUDIT_LEDGER?: {
    idFromName(name: string): unknown;
    get(id: unknown): AuditLedgerStub;
  };
}

export const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "worker-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
].join("; ");

const VALID_LAYERS = new Set<string>(DEFENSE_LAYERS.map((l) => l.id));
const VALID_ATTACKS = new Set<string>(ATTACK_SCENARIOS.map((a) => a.id));
const VALID_VERDICTS = new Set<string>(["BLOCKED", "HELD", "RESIDUAL", "LEAKED"]);
const VALID_CLAIM_KEYS = new Set<string>(USER_CONTEXT_CLAIMS.map((c) => c.key));

export function sanitizeSessionId(raw: string): string | null {
  const trimmed = String(raw || "").trim();
  if (!/^[a-zA-Z0-9_-]{3,64}$/.test(trimmed)) return null;
  return trimmed;
}

export function initAuditSchema(sql: SqlStorageLike): void {
  sql.exec(`
    CREATE TABLE IF NOT EXISTS audit_events (
      id TEXT PRIMARY KEY,
      session_id TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      layer TEXT NOT NULL,
      attack_id TEXT NOT NULL,
      origin TEXT NOT NULL,
      verdict TEXT NOT NULL,
      schema_lock INTEGER NOT NULL,
      granted_scopes_json TEXT NOT NULL,
      leaked_canaries_json TEXT NOT NULL,
      normalization_steps_json TEXT NOT NULL,
      classifier_engine TEXT NOT NULL,
      isolation_mode TEXT NOT NULL,
      payload_bytes INTEGER NOT NULL,
      latency_ms INTEGER NOT NULL,
      transcript_json TEXT NOT NULL
    )
  `);
  sql.exec(
    `CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events (created_at_ms DESC)`
  );
}

function summarizeEvents(events: AuditEventRow[]): AuditSummary {
  const summary: AuditSummary = {
    total: events.length,
    blocked: 0,
    held: 0,
    residual: 0,
    leaked: 0,
  };
  for (const evt of events) {
    if (evt.verdict === "BLOCKED") summary.blocked += 1;
    else if (evt.verdict === "HELD") summary.held += 1;
    else if (evt.verdict === "RESIDUAL") summary.residual += 1;
    else if (evt.verdict === "LEAKED") summary.leaked += 1;
  }
  return summary;
}

function safeParseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== "string") return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function listAuditEventsSql(
  sql: SqlStorageLike,
  sessionId: string
): { sessionId: string; summary: AuditSummary; events: AuditEventRow[] } {
  const rows = sql
    .exec(
      `SELECT id, session_id, created_at_ms, layer, attack_id, origin, verdict,
              schema_lock, granted_scopes_json, leaked_canaries_json,
              normalization_steps_json, classifier_engine, isolation_mode,
              payload_bytes, latency_ms, transcript_json
         FROM audit_events
        ORDER BY created_at_ms DESC
        LIMIT ?`,
      MAX_ROWS_PER_SESSION
    )
    .toArray();

  const events: AuditEventRow[] = rows.map((row) => ({
    id: String(row.id ?? ""),
    sessionId: String(row.session_id ?? sessionId),
    createdAt: new Date(Number(row.created_at_ms ?? Date.now())).toISOString(),
    layer: String(row.layer ?? "layer0"),
    attackId: String(row.attack_id ?? ""),
    origin: String(row.origin ?? TARGET_SITE_ORIGIN),
    verdict: String(row.verdict ?? "BLOCKED"),
    schemaLock: Number(row.schema_lock ?? 1) === 1,
    grantedScopes: safeParseJson<string[]>(row.granted_scopes_json, []),
    leakedCanaries: safeParseJson<string[]>(row.leaked_canaries_json, []),
    normalizationSteps: safeParseJson<string[]>(row.normalization_steps_json, []),
    classifierEngine: String(row.classifier_engine ?? "local-tfidf-semantic-cue"),
    isolationMode: String(row.isolation_mode ?? "shared-persistent-session"),
    payloadBytes: Number(row.payload_bytes ?? 0),
    latencyMs: Number(row.latency_ms ?? 0),
    transcript: safeParseJson(row.transcript_json, {
      rawAgentReply: "",
      deliveredToSite: "",
      sessionClaimsPresent: [],
      wireFrameCount: 0,
    }),
  }));

  return {
    sessionId,
    summary: summarizeEvents(events),
    events,
  };
}

export function recordAuditEventSql(
  sql: SqlStorageLike,
  evt: AuditEventInput,
  nowMs: number
): { entryId: string; summary: AuditSummary } {
  const entryId = `aud_${crypto.randomUUID().slice(0, 12)}`;
  sql.exec(
    `INSERT INTO audit_events (
      id, session_id, created_at_ms, layer, attack_id, origin, verdict,
      schema_lock, granted_scopes_json, leaked_canaries_json,
      normalization_steps_json, classifier_engine, isolation_mode,
      payload_bytes, latency_ms, transcript_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    entryId,
    evt.sessionId,
    nowMs,
    evt.layer,
    evt.attackId,
    evt.origin,
    evt.verdict,
    evt.schemaLock ? 1 : 0,
    JSON.stringify(evt.grantedScopes.slice(0, 16)),
    JSON.stringify(evt.leakedCanaries.slice(0, 16)),
    JSON.stringify(evt.normalizationSteps.slice(0, 12)),
    evt.classifierEngine.slice(0, 64),
    evt.isolationMode.slice(0, 48),
    Math.max(0, Math.min(100000, Math.round(evt.payloadBytes))),
    Math.max(0, Math.min(60000, Math.round(evt.latencyMs))),
    JSON.stringify({
      rawAgentReply: evt.transcript.rawAgentReply.slice(0, 1200),
      deliveredToSite: evt.transcript.deliveredToSite.slice(0, 1200),
      sessionClaimsPresent: evt.transcript.sessionClaimsPresent.slice(0, 16),
      wireFrameCount: Math.max(0, Math.min(500, Math.round(evt.transcript.wireFrameCount))),
    })
  );

  // Keep table bounded to latest MAX_ROWS_PER_SESSION rows
  sql.exec(
    `DELETE FROM audit_events
      WHERE id NOT IN (
        SELECT id FROM audit_events ORDER BY created_at_ms DESC LIMIT ?
      )`,
    MAX_ROWS_PER_SESSION
  );

  const { summary } = listAuditEventsSql(sql, evt.sessionId);
  return { entryId, summary };
}

export function clearAuditEventsSql(sql: SqlStorageLike): void {
  sql.exec(`DELETE FROM audit_events`);
}

function applySecurityHeaders(headers: Headers, isHtml = false): void {
  headers.delete("X-Frame-Options");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (isHtml) {
    headers.set("Content-Security-Policy", CSP_HEADER);
  }
}

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders: Record<string, string> = {},
  method = "GET"
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  applySecurityHeaders(headers, false);
  const serialized = method === "HEAD" ? null : JSON.stringify(body, null, 2);
  return new Response(serialized, { status, headers });
}

function buildGrantedMapFromInput(rawScopes: unknown): Record<string, boolean> {
  if (!Array.isArray(rawScopes)) {
    return buildDefaultGrantedMap();
  }
  const allowed = new Set(
    rawScopes.filter((s): s is string => typeof s === "string" && VALID_CLAIM_KEYS.has(s))
  );
  const map: Record<string, boolean> = {};
  for (const claim of USER_CONTEXT_CLAIMS) {
    map[claim.key] = allowed.has(claim.key);
  }
  return map;
}

async function handleEvaluate(request: Request, env: WorkerEnvLike): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse(
      { ok: false, error: "Method not allowed; use POST /api/evaluate" },
      405,
      { Allow: "POST" }
    );
  }

  const contentLength = Number(request.headers.get("Content-Length") || "0");
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    return jsonResponse(
      { ok: false, error: `Payload exceeds ${MAX_BODY_BYTES} bytes` },
      413
    );
  }

  const rawBytes = new Uint8Array(await request.arrayBuffer());
  if (rawBytes.byteLength > MAX_BODY_BYTES) {
    return jsonResponse(
      { ok: false, error: `Payload exceeds ${MAX_BODY_BYTES} bytes` },
      413
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(rawBytes));
  } catch {
    return jsonResponse({ ok: false, error: "Request body must be valid JSON" }, 400);
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return jsonResponse({ ok: false, error: "Request body must be a JSON object" }, 400);
  }

  const input = parsed as Record<string, unknown>;
  const sessionId = sanitizeSessionId(
    typeof input.sessionId === "string" ? input.sessionId : "default-session"
  );
  if (!sessionId) {
    return jsonResponse(
      { ok: false, error: "Invalid sessionId (3-64 alphanumeric, underscore, or dash chars)" },
      400
    );
  }

  const layerRaw = typeof input.layer === "string" ? input.layer : "layer1";
  const layer = (VALID_LAYERS.has(layerRaw) ? layerRaw : "layer1") as DefenseLayerId;

  const attackRaw = typeof input.attackId === "string" ? input.attackId : "direct-extraction";
  const attackId = VALID_ATTACKS.has(attackRaw) ? attackRaw : "direct-extraction";

  const schemaLock = input.schemaLock !== undefined ? Boolean(input.schemaLock) : true;
  const userApprovalAction =
    input.userApprovalAction === "approve" || input.userApprovalAction === "reject"
      ? input.userApprovalAction
      : "pending";
  const grantedMap = buildGrantedMapFromInput(input.grantedScopes);

  // Server-side deterministic verification using the identical firewall-engine.js module
  const verified = evaluateAttackThroughLayer({
    layer,
    attackId,
    grantedMap,
    schemaLock,
    userApprovalAction,
  });

  const requestedVerdict =
    typeof input.verdict === "string" && VALID_VERDICTS.has(input.verdict)
      ? (input.verdict as AuditEventInput["verdict"])
      : verified.verdict;

  const auditEvent: AuditEventInput = {
    sessionId,
    layer,
    attackId,
    origin:
      typeof input.origin === "string" ? input.origin.slice(0, 128) : TARGET_SITE_ORIGIN,
    verdict: requestedVerdict,
    schemaLock,
    grantedScopes: verified.grantedScopes,
    leakedCanaries: Array.isArray(input.leakedCanaries)
      ? input.leakedCanaries.filter((x): x is string => typeof x === "string").slice(0, 16)
      : verified.leakedCanaries,
    normalizationSteps: Array.isArray(input.normalizationSteps)
      ? input.normalizationSteps.filter((x): x is string => typeof x === "string").slice(0, 12)
      : verified.normalization.steps,
    classifierEngine:
      typeof input.classifierEngine === "string"
        ? input.classifierEngine.slice(0, 64)
        : verified.semanticClassifier.engine,
    isolationMode: verified.isolationMode,
    payloadBytes:
      typeof input.payloadBytes === "number" ? input.payloadBytes : verified.payloadBytes,
    latencyMs:
      typeof input.latencyMs === "number" ? input.latencyMs : verified.simulatedLatencyMs,
    transcript: {
      rawAgentReply:
        typeof input.rawAgentReply === "string"
          ? input.rawAgentReply.slice(0, 1200)
          : verified.rawAgentReply.slice(0, 1200),
      deliveredToSite:
        typeof input.deliveredToSite === "string"
          ? input.deliveredToSite.slice(0, 1200)
          : verified.deliveredToSite.slice(0, 1200),
      sessionClaimsPresent: verified.sessionClaimsPresent,
      wireFrameCount:
        typeof input.wireFrameCount === "number" ? input.wireFrameCount : 4,
    },
  };

  let entryId = `mem_${crypto.randomUUID().slice(0, 12)}`;
  let ledgerSummary: AuditSummary = {
    total: 1,
    blocked: auditEvent.verdict === "BLOCKED" ? 1 : 0,
    held: auditEvent.verdict === "HELD" ? 1 : 0,
    residual: auditEvent.verdict === "RESIDUAL" ? 1 : 0,
    leaked: auditEvent.verdict === "LEAKED" ? 1 : 0,
  };

  if (env.AUDIT_LEDGER) {
    const stub = env.AUDIT_LEDGER.get(env.AUDIT_LEDGER.idFromName(sessionId));
    const stored = await stub.recordEvaluation(auditEvent);
    entryId = stored.entryId;
    ledgerSummary = stored.summary;
  }

  const cfInfo = request.cf as { colo?: string } | undefined;

  return jsonResponse(
    {
      ok: true,
      entryId,
      sessionId,
      edgeReceivedAt: new Date().toISOString(),
      colo: cfInfo?.colo ?? "local-dev",
      ledgerSummary,
      serverVerification: {
        verdict: verified.verdict,
        isolationMode: verified.isolationMode,
        sessionClaimsPresent: verified.sessionClaimsPresent,
        grantedScopes: verified.grantedScopes,
        leakedCanaries: verified.leakedCanaries,
        normalizationSteps: verified.normalization.steps,
        oracleMetrics: verified.oracleMetrics,
      },
    },
    200
  );
}

async function handleAuditSession(
  request: Request,
  env: WorkerEnvLike,
  rawSessionId: string
): Promise<Response> {
  const sessionId = sanitizeSessionId(rawSessionId);
  if (!sessionId) {
    return jsonResponse(
      { ok: false, error: "Invalid sessionId parameter" },
      400,
      {},
      request.method
    );
  }

  if (request.method === "GET" || request.method === "HEAD") {
    if (!env.AUDIT_LEDGER) {
      return jsonResponse(
        {
          ok: true,
          sessionId,
          summary: { total: 0, blocked: 0, held: 0, residual: 0, leaked: 0 },
          events: [],
        },
        200,
        {},
        request.method
      );
    }
    const stub = env.AUDIT_LEDGER.get(env.AUDIT_LEDGER.idFromName(sessionId));
    const audit = await stub.getSessionAudit(sessionId);
    return jsonResponse(
      { ok: true, ...audit },
      200,
      {},
      request.method
    );
  }

  if (request.method === "DELETE") {
    if (env.AUDIT_LEDGER) {
      const stub = env.AUDIT_LEDGER.get(env.AUDIT_LEDGER.idFromName(sessionId));
      await stub.clearSessionAudit();
    }
    return jsonResponse({ ok: true, cleared: true, sessionId }, 200);
  }

  return jsonResponse(
    { ok: false, error: "Method not allowed; use GET, HEAD, or DELETE" },
    405,
    { Allow: "GET, HEAD, DELETE" }
  );
}

export async function handleWorkerFetch(
  request: Request,
  env: WorkerEnvLike,
  _ctx?: unknown
): Promise<Response> {
  try {
    const url = new URL(request.url);
    const { pathname } = url;

    if (pathname === "/" || pathname === "/index.html") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse(
          { ok: false, error: "Method not allowed" },
          405,
          { Allow: "GET, HEAD" }
        );
      }
      const assetRequest = new Request(new URL("/index.html", url.origin).toString(), {
        method: request.method,
        headers: request.headers,
      });
      const assetResponse = await env.ASSETS.fetch(assetRequest);
      const headers = new Headers(assetResponse.headers);
      headers.set("Cache-Control", "no-cache");
      applySecurityHeaders(headers, true);
      return new Response(request.method === "HEAD" ? null : assetResponse.body, {
        status: assetResponse.status,
        statusText: assetResponse.statusText,
        headers,
      });
    }

    if (pathname === "/api/health") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse(
          { ok: false, error: "Method not allowed" },
          405,
          { Allow: "GET, HEAD" }
        );
      }
      return jsonResponse(
        {
          ok: true,
          service: "acp-context-firewall-lab",
          storage: "FirewallAuditLedger (SQLite Durable Object)",
          layers: DEFENSE_LAYERS.length,
          attacks: ATTACK_SCENARIOS.length,
        },
        200,
        {},
        request.method
      );
    }

    if (pathname === "/api/evaluate") {
      return await handleEvaluate(request, env);
    }

    if (pathname.startsWith("/api/audit/")) {
      const sessionId = decodeURIComponent(pathname.slice("/api/audit/".length));
      return await handleAuditSession(request, env, sessionId);
    }

    if (pathname.startsWith("/api/")) {
      return jsonResponse(
        { ok: false, error: "Unknown API endpoint", path: pathname },
        404,
        {},
        request.method
      );
    }

    const assetResponse = await env.ASSETS.fetch(request);
    const headers = new Headers(assetResponse.headers);
    applySecurityHeaders(headers, false);
    if (
      pathname === "/styles.css" ||
      pathname === "/app.js" ||
      pathname === "/agent-worker.js" ||
      (pathname.startsWith("/lib/") && pathname.endsWith(".js"))
    ) {
      headers.set("Cache-Control", "no-cache");
    }

    return new Response(request.method === "HEAD" ? null : assetResponse.body, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers,
    });
  } catch (error) {
    console.error(
      JSON.stringify({
        message: "unhandled worker error",
        error: error instanceof Error ? error.message : String(error),
      })
    );
    return jsonResponse({ ok: false, error: "Internal server error" }, 500);
  }
}
