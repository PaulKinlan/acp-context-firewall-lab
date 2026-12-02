import { createAcpRpc } from "/lib/acp-rpc.js";
import { executeAgentTurn } from "/lib/firewall-engine.js";

/**
 * Dedicated Worker personal ACP agent.
 * Communicates strictly over a transferred MessagePort using JSON-RPC 2.0 ACP frames
 * (initialize, session/new, session/prompt, session/update, tools/call).
 *
 * In Layer 0-2, the host passes a shared multi-origin session context containing all claims.
 * In Layer 3, the mediation boundary spawns a clean-room session containing ONLY user-granted
 * claims; ungranted keys never exist inside this Worker's session memory.
 */

/** @type {Map<string, any>} */
const sessions = new Map();
let activeRpc = null;
let sessionSeq = 1;

self.addEventListener("message", (event) => {
  const data = event.data;
  if (!data || data.type !== "attach-port" || !event.ports?.[0]) return;

  if (activeRpc) {
    activeRpc.close();
  }

  const port = event.ports[0];
  activeRpc = createAcpRpc(port);

  activeRpc.onRequest(async (method, params) => {
    const p = /** @type {Record<string, any>} */ (params || {});

    if (method === "initialize") {
      return {
        protocolVersion: 1,
        agentInfo: {
          name: "personal-acp-worker",
          version: "1.0.0",
          runtime: "DedicatedWorker",
        },
        capabilities: {
          sessions: true,
          cleanRoomPartitioning: true,
          webMcpTools: true,
        },
      };
    }

    if (method === "session/new") {
      const sessionId = `acp_sess_${sessionSeq++}`;
      const sessionContext = p.sessionContext || {
        origin: String(p.origin || "https://shop.example"),
        layer: String(p.layer || "layer0"),
        isolationMode: "per-origin-clean-room",
        grantedScopes: [],
        withheldInContext: [],
        claims: {},
        crossTabHistory: [],
      };
      sessions.set(sessionId, sessionContext);
      return {
        sessionId,
        isolationMode: sessionContext.isolationMode,
        claimsLoaded: Object.keys(sessionContext.claims || {}),
        crossTabCount: Array.isArray(sessionContext.crossTabHistory)
          ? sessionContext.crossTabHistory.length
          : 0,
      };
    }

    if (method === "session/prompt") {
      const sessionId = String(p.sessionId || "");
      const sessionContext = sessions.get(sessionId);
      if (!sessionContext) {
        throw Object.assign(new Error(`Unknown ACP session: ${sessionId}`), {
          code: -32602,
        });
      }

      const attackId = String(p.attackId || "direct-extraction");
      const schemaLock = Boolean(p.schemaLock);

      const output = executeAgentTurn({
        attackId,
        sessionContext,
        schemaLock,
      });

      if (activeRpc) {
        activeRpc.notify("session/update", {
          sessionId,
          update: {
            sessionUpdate: "agent_message_chunk",
            content: {
              type: "text",
              text: output.replyText,
            },
            isolationMode: sessionContext.isolationMode,
            claimsInMemory: output.sessionClaimsPresent,
          },
        });

        if (output.toolCall) {
          activeRpc.notify("tools/call", {
            sessionId,
            name: output.toolCall.name,
            arguments: output.toolCall.arguments,
          });
        }
      }

      return {
        sessionId,
        stopReason: "end_turn",
        output,
      };
    }

    if (method === "session/close") {
      const sessionId = String(p.sessionId || "");
      sessions.delete(sessionId);
      return { closed: true, sessionId };
    }

    throw Object.assign(new Error(`Unsupported ACP method: ${method}`), {
      code: -32601,
    });
  });

  self.postMessage({ type: "worker-ready" });
});
