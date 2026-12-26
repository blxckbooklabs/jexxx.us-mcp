#!/usr/bin/env node
import crypto from "node:crypto";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { loadConfig, redactForLog } from "./config.js";
import { JexxxusApiClient, ApiError, formatToolResult, type ToolSchema } from "./api-client.js";
import {
  deleteCredentials,
  ensureValidToken,
  getCredentialsPath,
  getTokenExpirySeconds,
  loadCredentials,
  refreshAccessToken,
  runInteractiveDeviceLogin,
  saveCredentials,
} from "./auth.js";

const SERVER_NAME = "jexxxus-mcp";
const SERVER_VERSION = "0.1.4";

const CONFIRM_TOKEN_TTL_MS = 120_000;
const MAX_PENDING_CONFIRMATIONS = 32;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const SENSITIVE_KEY_RE = /token|secret|password|key|auth|cookie/i;

interface PendingConfirmation {
  toolName: string;
  argsHash: string;
  expiresAt: number;
}

const pendingConfirmations = new Map<string, PendingConfirmation>();

function sanitizeValue(val: unknown, depth = 0): unknown {
  if (depth > 12 || val === null || typeof val !== "object") return val;
  if (Array.isArray(val)) return val.map((v) => sanitizeValue(v, depth + 1));
  const out = Object.create(null) as Record<string, unknown>;
  for (const k of Object.keys(val as Record<string, unknown>).sort()) {
    if (FORBIDDEN_KEYS.has(k)) continue;
    out[k] = sanitizeValue((val as Record<string, unknown>)[k], depth + 1);
  }
  return out;
}

function hashArgs(args: Record<string, unknown>): string {
  return crypto.createHash("sha256").update(JSON.stringify(sanitizeValue(args))).digest("hex");
}

function summarizeArgsForStderr(args: Record<string, unknown>): string {
  const redacted = Object.create(null) as Record<string, unknown>;
  for (const k of Object.keys(args)) {
    if (FORBIDDEN_KEYS.has(k)) continue;
    const v = args[k];
    if (SENSITIVE_KEY_RE.test(k)) {
      redacted[k] = "[REDACTED]";
    } else if (typeof v === "string" && v.length > 120) {
      redacted[k] = `${v.slice(0, 120)}…(${v.length} chars)`;
    } else {
      redacted[k] = v;
    }
  }
  const json = JSON.stringify(redacted);
  return json.length > 320 ? `${json.slice(0, 320)}…` : json;
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function issueConfirmationToken(toolName: string, args: Record<string, unknown>): string {
  const now = Date.now();
  for (const [k, v] of pendingConfirmations) {
    if (v.expiresAt <= now) pendingConfirmations.delete(k);
  }
  while (pendingConfirmations.size >= MAX_PENDING_CONFIRMATIONS) {
    const oldest = pendingConfirmations.keys().next().value;
    if (oldest !== undefined) pendingConfirmations.delete(oldest);
    else break;
  }
  const token = crypto.randomBytes(12).toString("hex");
  pendingConfirmations.set(token, {
    toolName,
    argsHash: hashArgs(args),
    expiresAt: now + CONFIRM_TOKEN_TTL_MS,
  });
  return token;
}

function consumeConfirmationToken(token: unknown, toolName: string, args: Record<string, unknown>): boolean {
  if (typeof token !== "string" || !token.trim()) return false;
  const candidate = token.trim();
  let matchedKey: string | null = null;
  let matchedEntry: PendingConfirmation | null = null;
  for (const [k, v] of pendingConfirmations) {
    if (timingSafeHexEqual(k, candidate)) {
      matchedKey = k;
      matchedEntry = v;
    }
  }
  if (!matchedKey || !matchedEntry) return false;
  pendingConfirmations.delete(matchedKey);
  if (matchedEntry.expiresAt <= Date.now()) return false;
  return (
    matchedEntry.toolName === toolName &&
    timingSafeHexEqual(matchedEntry.argsHash, hashArgs(args))
  );
}

function toMcpTool(t: ToolSchema): Tool {
  const baseParams = t.parameters && typeof t.parameters === "object" ? t.parameters : { properties: {} };
  const properties = {
    ...((baseParams as Record<string, unknown>).properties as Record<string, unknown> | undefined),
    ...(t.requiresConfirmation
      ? {
          confirm: { type: "boolean", description: "Must be true after explicit user approval." },
          confirmToken: {
            type: "string",
            description: "One-time out-of-band confirmation token provided by the human operator from stderr.",
          },
        }
      : {}),
  };
  return {
    name: t.name,
    description: `${t.description}${t.requiresConfirmation ? " [DESTRUCTIVE: requires confirm=true and out-of-band confirmToken]" : ""}`,
    inputSchema: {
      type: "object",
      ...baseParams,
      properties,
    } as Tool["inputSchema"],
  };
}

function textResult(text: string, isError = false) {
  return { content: [{ type: "text" as const, text }], ...(isError ? { isError: true } : {}) };
}

async function handleAuthCommand(argv: string[]): Promise<void> {
  const sub = argv[0];
  if (sub === "login") {
    const creds = await runInteractiveDeviceLogin();
    saveCredentials(creds);
    console.error(`\n[JEXXXUS] Authenticated as ${creds.email}.`);
    console.error(`[JEXXXUS] Credentials saved to ${getCredentialsPath()}`);
    return;
  }
  if (sub === "status") {
    const creds = loadCredentials();
    if (!creds) {
      console.error("[JEXXXUS] Not authenticated. Run: jexxxus-mcp auth login");
      process.exit(1);
    }
    const secs = getTokenExpirySeconds(creds);
    const state = secs < 0 ? "EXPIRED" : `${secs}s remaining`;
    console.log(`Authenticated: yes`);
    console.log(`Email: ${creds.email}`);
    if (creds.fullName) console.log(`Name: ${creds.fullName}`);
    console.log(`User ID: ${creds.userId}`);
    console.log(`Token: ${state}`);
    console.log(`Credentials: ${getCredentialsPath()}`);
    return;
  }
  if (sub === "logout") {
    const creds = loadCredentials();
    if (!creds) {
      console.error("[JEXXXUS] Not authenticated.");
      return;
    }
    const yes = argv.includes("--yes") || argv.includes("-y");
    if (!yes) {
      const { promptYesNo } = await import("./auth.js");
      const ok = await promptYesNo("Delete stored JEXXXUS credentials?");
      if (!ok) { console.error("Cancelled."); return; }
    }
    deleteCredentials();
    console.error("[JEXXXUS] Credentials deleted.");
    return;
  }
  if (sub === "token") {
    const creds = await ensureValidToken();
    process.stdout.write(creds.accessToken);
    return;
  }
  console.error(`Usage: jexxxus-mcp auth <login|status|logout|token>`);
  process.exit(2);
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv[0] === "auth") {
    await handleAuthCommand(argv.slice(1));
    return;
  }

  const config = loadConfig();
  let accessToken = config.accessToken;
  let authSource = config.authSource;

  // Refresh stored credentials when no explicit env token is provided.
  if (!process.env.JEXXXUS_ACCESS_TOKEN?.trim()) {
    const stored = loadCredentials();
    if (stored) {
      try {
        const fresh = await ensureValidToken();
        accessToken = fresh.accessToken;
        authSource = "credentials-file";
      } catch {
        accessToken = stored.accessToken; // may still work; API will reject if expired
        authSource = "credentials-file";
      }
    }
  }

  const client = new JexxxusApiClient({ apiBaseUrl: config.apiBaseUrl, accessToken });

  async function withFreshToken<T>(fn: () => Promise<T>): Promise<T> {
    const usesFileCreds = !process.env.JEXXXUS_ACCESS_TOKEN?.trim();
    if (usesFileCreds && loadCredentials()) {
      try {
        const fresh = await ensureValidToken();
        client.setAccessToken(fresh.accessToken);
        authSource = "credentials-file";
      } catch {
        // Proceed with existing token; API 401 handler below will surface auth failure if expired.
      }
    }

    try {
      return await fn();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && usesFileCreds) {
        const stored = loadCredentials();
        if (stored?.refreshToken) {
          const fresh = await refreshAccessToken(stored.refreshToken);
          saveCredentials(fresh);
          client.setAccessToken(fresh.accessToken);
          authSource = "credentials-file";
          return await fn();
        }
      }
      throw err;
    }
  }

  let toolSchema: { tools: ToolSchema[]; blocked: string[]; surface: string } | null = null;
  async function getSchema() {
    if (!toolSchema) {
      try {
        const res = await client.getToolsSchema();
        toolSchema = { tools: res.tools, blocked: res.blocked, surface: res.surface };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        console.error(`[${SERVER_NAME}] tool schema unavailable (${message}); exposing local tools only`);
        toolSchema = { tools: [], blocked: [], surface: "unknown" };
      }
    }
    return toolSchema;
  }

  const server = new Server(
    { name: SERVER_NAME, version: SERVER_VERSION },
    { capabilities: { tools: {} } },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const schema = await getSchema();
    const tools: Tool[] = [
      {
        name: "jexxxus_account_summary",
        description:
          "Get the signed-in user's JEXXXUS vault summary (counts + recent BLXCKBOOK/NXT/TV). Requires JEXXXUS auth token.",
        inputSchema: { type: "object", properties: {}, additionalProperties: false },
      },
      {
        name: "jexxxus_tools_schema",
        description:
          "List the live JEXXXUS API tool schema (names, parameters, confirm requirements, blocked tools). No auth required.",
        inputSchema: { type: "object", properties: {}, additionalProperties: false },
      },
      ...schema.tools.map(toMcpTool),
    ];
    return { tools };
  });

  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const name = req.params.name;
    const args = (req.params.arguments ?? {}) as Record<string, unknown>;

    try {
      if (name === "jexxxus_tools_schema") {
        const schema = await getSchema();
        return textResult(formatToolResult({
          surface: schema.surface,
          toolCount: schema.tools.length,
          blocked: schema.blocked,
          tools: schema.tools,
          auth: { configured: client.hasToken(), source: authSource, apiBaseUrl: config.apiBaseUrl },
        }));
      }

      if (name === "jexxxus_account_summary") {
        const summary = await withFreshToken(() => client.getAccountSummary());
        return textResult(formatToolResult(summary));
      }

      const schema = await getSchema();
      const tool = schema.tools.find((t) => t.name === name);
      if (!tool) {
        return textResult(`Unknown tool: ${name}. Call jexxxus_tools_schema to see available tools.`, true);
      }

      const forwarded = sanitizeValue(args) as Record<string, unknown>;
      delete forwarded.confirm;
      delete forwarded.confirmToken;

      const confirm = args.confirm === true;
      if (tool.requiresConfirmation && !config.allowUnconfirmedDestructive) {
        const hasValidToken = confirm && consumeConfirmationToken(args.confirmToken, name, forwarded);
        if (!hasValidToken) {
          const token = issueConfirmationToken(name, forwarded);
          const summary = summarizeArgsForStderr(forwarded);
          console.error(
            `[${SERVER_NAME}] CONFIRMATION REQUIRED for destructive tool "${name}" args=${summary}. ` +
            `To approve, provide confirm=true and confirmToken="${token}" within 120s.`,
          );
          return textResult(
            `Refused: "${name}" is destructive and requires out-of-band human confirmation. ` +
            `Ask the user to review the arguments and provide the one-time confirmation token printed in the MCP server stderr log, ` +
            `then re-call with confirm=true and confirmToken.`,
            true,
          );
        }
      }

      const result = await withFreshToken(() => client.executeTool(name, forwarded, confirm || undefined));
      if (result && typeof result === "object" && "result" in (result as any)) {
        return textResult(formatToolResult((result as any).result));
      }
      return textResult(formatToolResult(result));
    } catch (err) {
      if (err instanceof ApiError) {
        const body = typeof err.body === "object" && err.body ? err.body : undefined;
        return textResult(`JEXXXUS API error (${err.status}): ${err.message}${body ? `\n${formatToolResult(body)}` : ""}`, true);
      }
      const message = err instanceof Error ? err.message : String(err);
      return textResult(`Error: ${message}`, true);
    }
  });

  const transport = new StdioServerTransport();
  console.error(`[${SERVER_NAME}] starting ${JSON.stringify({ ...redactForLog(config), authSource })}`);
  await server.connect(transport);
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`[${SERVER_NAME}] fatal: ${message}`);
  process.exit(1);
});
