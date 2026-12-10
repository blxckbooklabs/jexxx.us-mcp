#!/usr/bin/env node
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
  runInteractiveDeviceLogin,
  saveCredentials,
} from "./auth.js";

const SERVER_NAME = "jexxxus-mcp";
const SERVER_VERSION = "0.1.0";

function toMcpTool(t: ToolSchema): Tool {
  return {
    name: t.name,
    description: `${t.description}${t.requiresConfirmation ? " [DESTRUCTIVE: requires confirm=true]" : ""}`,
    inputSchema: {
      type: "object",
      ...(t.parameters && typeof t.parameters === "object" ? t.parameters : { properties: {} }),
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
        const summary = await client.getAccountSummary();
        return textResult(formatToolResult(summary));
      }

      const schema = await getSchema();
      const tool = schema.tools.find((t) => t.name === name);
      if (!tool) {
        return textResult(`Unknown tool: ${name}. Call jexxxus_tools_schema to see available tools.`, true);
      }

      const confirm = args.confirm === true;
      if (tool.requiresConfirmation && !confirm && !config.allowUnconfirmedDestructive) {
        return textResult(
          `Refused: "${name}" is destructive and requires confirm=true. Re-call with confirm=true only after explicit user confirmation. (Server-side JEXXXUS_API_BASE_URL=${config.apiBaseUrl})`,
          true,
        );
      }

      const forwarded: Record<string, unknown> = { ...args };
      delete forwarded.confirm;

      const result = await client.executeTool(name, forwarded, confirm || undefined);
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
