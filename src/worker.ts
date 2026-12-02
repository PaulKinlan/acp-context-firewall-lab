import { DurableObject } from "cloudflare:workers";
import {
  type AuditEventInput,
  type AuditEventRow,
  type AuditSummary,
  TWENTY_FOUR_HOURS_MS,
  clearAuditEventsSql,
  handleWorkerFetch,
  initAuditSchema,
  listAuditEventsSql,
  recordAuditEventSql,
} from "./worker-routes.ts";

export type { AuditEventInput, AuditEventRow, AuditSummary };

export class FirewallAuditLedger extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      initAuditSchema(this.ctx.storage.sql);
    });
  }

  async recordEvaluation(
    evt: AuditEventInput
  ): Promise<{ entryId: string; summary: AuditSummary }> {
    const now = Date.now();
    const result = recordAuditEventSql(this.ctx.storage.sql, evt, now);
    await this.ctx.storage.setAlarm(now + TWENTY_FOUR_HOURS_MS);
    return result;
  }

  async getSessionAudit(sessionId: string): Promise<{
    sessionId: string;
    summary: AuditSummary;
    events: AuditEventRow[];
  }> {
    return listAuditEventsSql(this.ctx.storage.sql, sessionId);
  }

  async clearSessionAudit(): Promise<void> {
    clearAuditEventsSql(this.ctx.storage.sql);
    await this.ctx.storage.deleteAlarm();
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext
  ): Promise<Response> {
    return handleWorkerFetch(request, env, ctx);
  },
} satisfies ExportedHandler<Env>;
