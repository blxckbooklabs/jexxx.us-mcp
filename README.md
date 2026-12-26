# JEXXXUS | MCP

MCP server for a JEXXXUS account. It exposes the signed-in user's own vault and creator tools to MCP clients (Claude, Cursor, Muse, Grok, and others) through `https://api.jexxx.us`.

## Get started

Node.js 20 or newer. No xdmin, Clerk, or Supabase credentials.

Add the server to your MCP client:

```json
{
  "mcpServers": {
    "jexxxus": {
      "command": "npx",
      "args": ["-y", "-p", "@jexxxus/mcp", "jexxxus-mcp"]
    }
  }
}
```

Sign in with your own account:

```bash
npx -y -p @jexxxus/mcp jexxxus-mcp auth login
```

Approve the device code at `https://secure.jexxx.us/auth/cli`. The session is stored in `~/.jexxxus/credentials.json` (mode `0600`). If you already ran `jexxxus auth login`, the MCP server reuses that session.

Then ask the agent to call `tools/list` and `jexxxus_account_summary`. Reads and writes use your account only. Destructive tools stop until you pass `confirm: true`.

- **Secure by default**: HTTPS-only API endpoints, no secrets committed, no Supabase/Clerk/admin keys required from users.
- **Same login as CLI**: authenticate with `secure.jexxx.us` device authorization; credentials are stored locally at `~/.jexxxus/credentials.json` (mode `0600`), same as `jexxxus auth login`.
- **Safe tool surface**: dangerous/local-only tools are not exposed (shell, local file read/write/edit, doctor, local notifications, local contact import). Destructive tools require explicit `confirm: true`.

## Requirements

- Node.js 20+
- A JEXXXUS account (sign in via secure.jexxx.us)

## Install

```bash
npm install -g @jexxxus/mcp
jexxxus-mcp auth login
```

Source checkout, for development:

```bash
git clone https://github.com/blxckbooklabs/jexxx.us-mcp.git
cd jexxx.us-mcp
npm install
npm run build
```

## Authenticate (same as CLI)

No Supabase/Clerk/private backend tokens are needed. Authenticate with the secure.jexxx.us device flow:

```bash
npx jexxxus-mcp auth login
```

This opens `https://secure.jexxx.us/auth/cli`, shows a code, polls for approval, then saves a JEXXXUS session token to `~/.jexxxus/credentials.json` (same file the CLI uses). If you already use `jexxxus auth login`, the MCP server will reuse that session automatically.

Other auth commands:

```bash
npx jexxxus-mcp auth status
npx jexxxus-mcp auth token   # prints a fresh access token (auto-refreshes)
npx jexxxus-mcp auth logout  # deletes local credentials
```

## Configure an MCP client

The npm command above is the supported setup. A local build can use:

```json
{
  "mcpServers": {
    "jexxxus": {
      "command": "npx",
      "args": ["--prefix", "/absolute/path/to/jexxx.us-mcp", "tsx", "src/index.ts"]
    }
  }
}
```

The server reads auth from, in order:

1. `JEXXXUS_ACCESS_TOKEN` (advanced/local only; a pre-issued Bearer token)
2. `~/.jexxxus/credentials.json` (created by `jexxxus-mcp auth login` or `jexxxus auth login`)

## Tools

On startup the server loads the live tool schema from `JEXXXUS | API` (`GET /api/v1/tools/schema`) and exposes those tools over MCP. It also provides two local helpers:

- `jexxxus_account_summary` — signed-in vault summary (BLXCKBOOK/NXT/TV counts). Requires auth.
- `jexxxus_tools_schema` — live tool schema + blocked tool list. No auth.

Tool calls are proxied to `POST /api/v1/tools/execute` with your Bearer token. The API enforces the same auth/RLS rules as the CLI.

### Destructive actions & confirmation guardrail

Tools marked destructive by the JEXXXUS schema require both `confirm: true` and a one-time, args-bound `confirmToken` (valid for 120s) printed to the MCP server's `stderr` log along with a redacted summary of the arguments:

```json
{ "name": "add_note", "arguments": { "body": "...", "confirm": true, "confirmToken": "<token-from-stderr>" } }
```

**Trust boundary:** The `confirm` / `confirmToken` gate is a **client-side human-in-the-loop discipline guardrail** designed to prevent accidental or unintended AI writes when the agent only has MCP access (and cannot read local `stderr` log files). It is **not** a cryptographic security boundary against a compromised bearer token or a local agent that has shell/file read access to the MCP server's `stderr` logs.

## Configuration

See [`.env.example`](.env.example). No backend secrets.

| Variable | Default | Purpose |
|---|---|---|
| `JEXXXUS_API_BASE_URL` | `https://api.jexxx.us` | JEXXXUS API base (strictly `https://*.jexxx.us` or loopback) |
| `JEXXXUS_SECURE_URL` | `https://secure.jexxx.us` | secure.jexxx.us base for device auth (`https://*.jexxx.us` or loopback) |
| `JEXXXUS_CREDENTIALS_PATH` | `~/.jexxxus/credentials.json` | CLI/MCP credentials file |
| `JEXXXUS_ACCESS_TOKEN` | *(empty)* | Advanced/local pre-issued Bearer token (prefer device login) |
| `JEXXXUS_ALLOW_UNCONFIRMED_DESTRUCTIVE` | `false` | Dangerous override (also requires `JEXXXUS_CONFIRM_BYPASS_ACK=I_ACCEPT_UNCONFIRMED_DESTRUCTIVE`); not recommended |

## Security

- No Supabase keys, Clerk secrets, or admin tokens are accepted or required.
- Tokens are never logged; startup logs redact config.
- HTTPS is enforced for non-local API/secure URLs.
- Credentials file is written with mode `0600` in `~/.jexxxus` (mode `0700`).
- Dangerous local tools (`run_shell`, local file tools, `run_doctor`, `send_notification`, `import_contacts`) are blocked by the API tool surface and not exposed as local bypasses.
- `.env` files are gitignored (`.env.example` is the only committed env file).

## Development

```bash
npm run typecheck
npm test
npm run build
npm run dev   # stdio MCP server (tsx)
```

## License

Apache-2.0.
