import { assertSafeBaseUrl, type ServerConfig } from "./config.js";

export class ApiError extends Error {
  status: number;
  body: unknown;
  constructor(status: number, message: string, body: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.body = body;
  }
}

export interface ToolSchema {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  requiresConfirmation: boolean;
}

export interface ToolsSchemaResponse {
  surface: string;
  contract: { transport: string; auth: string; confirm: string };
  tools: ToolSchema[];
  count: number;
  blocked: string[];
}

export class JexxxusApiClient {
  private readonly baseUrl: string;
  private token: string | null;

  constructor(config: Pick<ServerConfig, "apiBaseUrl" | "accessToken">) {
    assertSafeBaseUrl(config.apiBaseUrl);
    this.baseUrl = config.apiBaseUrl.replace(/\/+$/, "");
    this.token = config.accessToken;
  }

  hasToken(): boolean {
    return Boolean(this.token);
  }

  setAccessToken(token: string | null): void {
    this.token = token;
  }

  private headers(auth: boolean): Record<string, string> {
    const h: Record<string, string> = { "accept": "application/json" };
    if (auth) {
      if (!this.token) throw new ApiError(401, "Missing JEXXXUS access token. Run `jexxxus auth login` and set JEXXXUS_ACCESS_TOKEN (or allow ~/.jexxxus/credentials.json).", null);
      h["authorization"] = `Bearer ${this.token}`;
    }
    return h;
  }

  private async request<T>(method: "GET" | "POST", path: string, opts: { auth: boolean; body?: unknown }): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    const res = await fetch(url, {
      method,
      headers: {
        ...this.headers(opts.auth),
        ...(opts.body === undefined ? {} : { "content-type": "application/json" }),
      },
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
    });
    const text = await res.text();
    let parsed: unknown = null;
    try { parsed = text ? JSON.parse(text) : null; } catch { parsed = text; }
    if (!res.ok) {
      const msg = typeof parsed === "object" && parsed && "message" in (parsed as any)
        ? String((parsed as any).message)
        : typeof parsed === "object" && parsed && "error" in (parsed as any)
          ? String((parsed as any).error)
          : `HTTP ${res.status}`;
      throw new ApiError(res.status, msg, parsed);
    }
    return parsed as T;
  }

  getToolsSchema(): Promise<ToolsSchemaResponse> {
    return this.request<ToolsSchemaResponse>("GET", "/api/v1/tools/schema", { auth: false });
  }

  getAccountSchema(): Promise<unknown> {
    return this.request("GET", "/api/v1/account/schema", { auth: false });
  }

  getAccountSummary(): Promise<unknown> {
    return this.request("GET", "/api/v1/account/summary", { auth: true });
  }

  executeTool(tool: string, args: Record<string, unknown> = {}, confirm?: boolean): Promise<unknown> {
    const body: Record<string, unknown> = { tool, args };
    if (confirm === true) body.confirm = true;
    return this.request("POST", "/api/v1/tools/execute", { auth: true, body });
  }
}

export function formatToolResult(value: unknown): string {
  if (typeof value === "string") return value;
  try { return JSON.stringify(value, null, 2); } catch { return String(value); }
}
