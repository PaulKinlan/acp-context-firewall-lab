export interface AcpRpcOptions {
  onFrame?: (direction: "in" | "out", frame: Record<string, unknown>) => void;
}

export interface AcpRpcPeer {
  port: MessagePort;
  request(method: string, params?: unknown): Promise<any>;
  notify(method: string, params?: unknown): void;
  onNotification(fn: (method: string, params: unknown) => void): () => void;
  onRequest(fn: (method: string, params: unknown) => Promise<unknown> | unknown): void;
  close(): void;
}

export function createAcpRpc(port: MessagePort, options?: AcpRpcOptions): AcpRpcPeer;
