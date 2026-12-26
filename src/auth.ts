import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import readline from "node:readline";

export interface Credentials {
  userId: string;
  email: string;
  fullName?: string;
  username?: string | null;
  imageUrl?: string | null;
  accessToken: string;
  refreshToken: string;
  expiresAt: string;
  refreshedAt: string;
}

interface CredentialsFile {
  providers?: unknown;
  credentials?: Credentials;
  accessToken?: string; // legacy/direct compat
}

const CREDS_DIR = path.join(os.homedir(), ".jexxxus");
const CREDS_PATH = path.join(CREDS_DIR, "credentials.json");

const SAFE_HOSTNAME_RE = /^[a-z0-9.-]+$/i;
const SHELL_META_RE = /[`$()|&;<>\\\r\n\0"']/;

export function getSecureBaseUrl(env: NodeJS.ProcessEnv = process.env): string {
  const v = (env.JEXXXUS_SECURE_URL ?? "").trim();
  if (!v) return "https://secure.jexxx.us";
  const url = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`);
  if (url.username || url.password) {
    throw new Error("JEXXXUS_SECURE_URL must not contain credentials.");
  }
  const host = url.hostname.toLowerCase();
  if (!SAFE_HOSTNAME_RE.test(host)) {
    throw new Error("JEXXXUS_SECURE_URL contains an invalid hostname.");
  }
  const isLocal = host === "localhost" || host === "127.0.0.1";
  const isJexxxus = host === "jexxx.us" || host.endsWith(".jexxx.us");
  if (!isJexxxus && !isLocal) {
    throw new Error("JEXXXUS_SECURE_URL must be an https://*.jexxx.us host (or localhost/127.0.0.1 for dev).");
  }
  if (url.protocol !== "https:" && !isLocal) {
    throw new Error("JEXXXUS_SECURE_URL must be https (or http://localhost for dev).");
  }
  return url.origin;
}

export function getCredentialsPath(): string {
  return (process.env.JEXXXUS_CREDENTIALS_PATH ?? "").trim() || CREDS_PATH;
}

function ensureCredsDir(): void {
  if (!fs.existsSync(CREDS_DIR)) fs.mkdirSync(CREDS_DIR, { mode: 0o700, recursive: true });
}

export function loadCredentials(): Credentials | null {
  const p = getCredentialsPath();
  try {
    if (!fs.existsSync(p)) return null;
    const stat = fs.statSync(p);
    const mode = stat.mode & 0o777;
    if (mode !== 0o600) {
      try { fs.chmodSync(p, 0o600); } catch { /* best effort */ }
    }
    const data = JSON.parse(fs.readFileSync(p, "utf-8")) as CredentialsFile & Partial<Credentials>;
    const creds = (data as Credentials).accessToken ? (data as Credentials) : data.credentials;
    return creds?.accessToken ? (creds as Credentials) : null;
  } catch {
    return null;
  }
}

export function saveCredentials(creds: Credentials): void {
  const p = getCredentialsPath();
  const dir = path.dirname(p);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { mode: 0o700, recursive: true });
  } else {
    try {
      const st = fs.statSync(dir);
      if ((st.mode & 0o777) !== 0o700) fs.chmodSync(dir, 0o700);
    } catch { /* best effort */ }
  }
  let existing: CredentialsFile = {};
  if (fs.existsSync(p)) {
    try { existing = JSON.parse(fs.readFileSync(p, "utf-8")) as CredentialsFile; } catch { existing = {}; }
  }
  const content = JSON.stringify({ ...existing, credentials: creds }, null, 2);
  const tmp = path.join(dir, `.credentials.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`);
  fs.writeFileSync(tmp, content, { mode: 0o600, flag: "wx" });
  try { fs.chmodSync(tmp, 0o600); } catch { /* best effort */ }
  fs.renameSync(tmp, p);
  try { fs.chmodSync(p, 0o600); } catch { /* best effort */ }
}

export function deleteCredentials(): void {
  const p = getCredentialsPath();
  if (!fs.existsSync(p)) return;
  const size = fs.statSync(p).size;
  fs.writeFileSync(p, crypto.randomBytes(Math.max(size, 32)));
  fs.unlinkSync(p);
}

export function isTokenValid(creds: Credentials | null): boolean {
  if (!creds) return false;
  const t = Date.parse(creds.expiresAt);
  return Number.isFinite(t) && t > Date.now();
}

export function getTokenExpirySeconds(creds: Credentials): number {
  const t = Date.parse(creds.expiresAt);
  if (!Number.isFinite(t)) return -1;
  return Math.floor((t - Date.now()) / 1000);
}

function generateCodeVerifier(): string {
  return crypto.randomBytes(96).toString("base64url");
}
function generateCodeChallenge(verifier: string): string {
  return crypto.createHash("sha256").update(verifier).digest("base64url");
}

type PollStatus = "pending" | "authorized" | "consumed" | "denied" | "expired" | "not_found";
interface PollResponse {
  status: PollStatus;
  refreshToken?: string;
  accessToken?: string;
  expiresAt?: string;
  userId?: string;
  email?: string;
  fullName?: string;
  username?: string | null;
  imageUrl?: string | null;
}

export async function startDeviceAuth(): Promise<{ userCode: string; codeVerifier: string; expiresIn: number; verificationUrl: string }> {
  const codeVerifier = generateCodeVerifier();
  const codeChallenge = generateCodeChallenge(codeVerifier);
  const base = getSecureBaseUrl();
  const res = await fetch(`${base}/api/auth/cli/device/start`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ codeChallenge }),
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({} as any));
    throw new Error((body as any)?.error ?? `Device auth start failed (${res.status})`);
  }
  const data = (await res.json()) as { userCode: string; expiresIn: number };
  return { userCode: data.userCode, codeVerifier, expiresIn: data.expiresIn, verificationUrl: `${base}/auth/cli` };
}

export function openBrowser(url: string): void {
  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    const isLocal = host === "localhost" || host === "127.0.0.1";
    if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocal)) {
      return;
    }
    if (!SAFE_HOSTNAME_RE.test(host)) {
      return;
    }
    const safeUrl = parsed.toString();
    if (SHELL_META_RE.test(safeUrl)) {
      return;
    }
    const [cmd, args]: [string, string[]] =
      process.platform === "darwin"
        ? ["open", [safeUrl]]
        : process.platform === "win32"
          ? ["cmd.exe", ["/c", "start", "", safeUrl]]
          : ["xdg-open", [safeUrl]];
    const child = spawn(cmd, args, { stdio: "ignore", detached: true, shell: false });
    child.on("error", () => { /* headless or missing opener */ });
    child.unref();
  } catch { /* headless */ }
}

export async function pollDeviceAuth(userCode: string, codeVerifier: string, timeoutSeconds: number): Promise<Credentials> {
  const base = getSecureBaseUrl();
  const deadline = Date.now() + timeoutSeconds * 1000;
  while (Date.now() < deadline) {
    const res = await fetch(`${base}/api/auth/cli/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ userCode, codeVerifier }),
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    const data = (await res.json().catch(() => ({}))) as Partial<PollResponse>;
    if (data.status === "consumed" && data.accessToken && data.refreshToken) {
      return {
        userId: data.userId ?? "",
        email: data.email ?? "",
        ...(data.fullName ? { fullName: data.fullName } : {}),
        ...(data.username !== undefined ? { username: data.username } : {}),
        ...(data.imageUrl !== undefined ? { imageUrl: data.imageUrl } : {}),
        accessToken: data.accessToken,
        refreshToken: data.refreshToken,
        expiresAt: data.expiresAt ?? new Date(Date.now() + 60_000).toISOString(),
        refreshedAt: new Date().toISOString(),
      };
    }
    if (data.status === "denied") throw new Error("Authorization was denied.");
    if (data.status === "expired" || data.status === "not_found") throw new Error("Device code expired. Run login again.");
    await new Promise((r) => setTimeout(r, 2000));
  }
  throw new Error(`Timed out waiting for authorization after ${timeoutSeconds}s.`);
}

export async function refreshAccessToken(refreshToken: string): Promise<Credentials> {
  const base = getSecureBaseUrl();
  const res = await fetch(`${base}/api/auth/cli/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ refreshToken }),
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({} as any));
    throw new Error((body as any)?.error ?? `Token refresh failed (${res.status}). Run login again.`);
  }
  const data = (await res.json()) as {
    accessToken: string;
    refreshToken?: string;
    expiresAt: string;
    userId: string;
    email: string;
    fullName?: string;
    username?: string | null;
    imageUrl?: string | null;
  };
  const existing = loadCredentials();
  // secure.jexxx.us rotates the refresh token on every refresh — persist the
  // replacement so subsequent refreshes do not fail with "Invalid refresh token".
  const nextRefreshToken =
    typeof data.refreshToken === "string" && data.refreshToken.length > 0
      ? data.refreshToken
      : refreshToken;
  return {
    userId: data.userId,
    email: data.email,
    fullName: data.fullName ?? existing?.fullName,
    username: data.username !== undefined ? data.username : existing?.username,
    imageUrl: data.imageUrl !== undefined ? data.imageUrl : existing?.imageUrl,
    accessToken: data.accessToken,
    refreshToken: nextRefreshToken,
    expiresAt: data.expiresAt,
    refreshedAt: new Date().toISOString(),
  };
}

let inflightRefresh: Promise<Credentials> | null = null;

export async function ensureValidToken(): Promise<Credentials> {
  const creds = loadCredentials();
  if (!creds) throw new Error("Not authenticated. Run: jexxxus-mcp auth login");
  if (isTokenValid(creds) && getTokenExpirySeconds(creds) > 45) return creds;
  if (!inflightRefresh) {
    inflightRefresh = refreshAccessToken(creds.refreshToken)
      .then((fresh) => {
        saveCredentials(fresh);
        return fresh;
      })
      .finally(() => {
        inflightRefresh = null;
      });
  }
  return inflightRefresh;
}

export async function promptYesNo(question: string): Promise<boolean> {
  if (!process.stdin.isTTY) return false;
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => {
    rl.on("close", () => resolve(false));
    rl.question(`${question} (y/N): `, (answer) => {
      rl.close();
      const n = answer.trim().toLowerCase();
      resolve(n === "y" || n === "yes");
    });
  });
}

export async function runInteractiveDeviceLogin(): Promise<Credentials> {
  const { userCode, codeVerifier, expiresIn, verificationUrl } = await startDeviceAuth();
  console.error(`\n[JEXXXUS] Authorize this MCP instance:\n`);
  console.error(`  Visit: ${verificationUrl}`);
  console.error(`  Code:  ${userCode}`);
  console.error(`  Expires in: ${Math.floor(expiresIn / 60)} minutes\n`);
  openBrowser(verificationUrl);
  console.error("Waiting for authorization...");
  return pollDeviceAuth(userCode, codeVerifier, expiresIn);
}
