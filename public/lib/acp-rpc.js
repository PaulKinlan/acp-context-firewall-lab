/**
 * Minimal JSON-RPC 2.0 peer over a MessagePort, modeled on port-authority's rpc(port).
 * Carries ACP (session/new, session/prompt, session/update, session/request_permission)
 * and WebMCP (tools/list, tools/call) frames with an optional wire-capture hook.
 */

/**
 * @param {MessagePort} port
 * @param {{ onFrame?: (direction: "in" | "out", frame: Record<string, unknown>) => void }} [options]
 */
export function createAcpRpc(port, options = {}) {
  let nextId = 1;
  /** @type {Map<number, { resolve: (v: unknown) => void, reject: (e: Error) => void }>} */
  const pending = new Map();
  /** @type {Set<(method: string, params: unknown) => void>} */
  const noteListeners = new Set();
  /** @type {((method: string, params: unknown) => Promise<unknown> | unknown) | null} */
  let requestHandler = null;
  const onFrame = typeof options.onFrame === "function" ? options.onFrame : null;

  /**
   * @param {Record<string, unknown>} frame
   */
  const send = (frame) => {
    if (onFrame) onFrame("out", frame);
    port.postMessage(frame);
  };

  /**
   * @param {MessageEvent} event
   */
  const handleMessage = async (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;
    if (onFrame) onFrame("in", msg);

    if (typeof msg.method === "string" && msg.id !== undefined) {
      /** @type {Record<string, unknown>} */
      let reply;
      try {
        if (!requestHandler) {
          const err = Object.assign(new Error(`Method not found: ${msg.method}`), {
            code: -32601,
          });
          throw err;
        }
        const result = await requestHandler(msg.method, msg.params);
        reply = { jsonrpc: "2.0", id: msg.id, result };
      } catch (err) {
        const errorObj = /** @type {{ code?: number, message?: string }} */ (err);
        reply = {
          jsonrpc: "2.0",
          id: msg.id,
          error: {
            code: typeof errorObj?.code === "number" ? errorObj.code : -32000,
            message: String(errorObj?.message || err),
          },
        };
      }
      send(reply);
      return;
    }

    if (typeof msg.method === "string") {
      for (const fn of noteListeners) {
        fn(msg.method, msg.params);
      }
      return;
    }

    if (typeof msg.id === "number" && pending.has(msg.id)) {
      const entry = pending.get(msg.id);
      pending.delete(msg.id);
      if (!entry) return;
      if (msg.error) {
        const rpcError = Object.assign(
          new Error(String(msg.error.message || "JSON-RPC error")),
          msg.error
        );
        entry.reject(rpcError);
      } else {
        entry.resolve(msg.result);
      }
    }
  };

  port.addEventListener("message", handleMessage);
  if (typeof port.start === "function") {
    port.start();
  }

  return {
    port,
    /**
     * @param {string} method
     * @param {unknown} [params]
     * @returns {Promise<any>}
     */
    request(method, params) {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        send({ jsonrpc: "2.0", id, method, params });
      });
    },
    /**
     * @param {string} method
     * @param {unknown} [params]
     */
    notify(method, params) {
      send({ jsonrpc: "2.0", method, params });
    },
    /**
     * @param {(method: string, params: unknown) => void} fn
     */
    onNotification(fn) {
      noteListeners.add(fn);
      return () => noteListeners.delete(fn);
    },
    /**
     * @param {(method: string, params: unknown) => Promise<unknown> | unknown} fn
     */
    onRequest(fn) {
      requestHandler = fn;
    },
    close() {
      port.removeEventListener("message", handleMessage);
      port.close();
      for (const entry of pending.values()) {
        entry.reject(new Error("MessagePort closed"));
      }
      pending.clear();
    },
  };
}
