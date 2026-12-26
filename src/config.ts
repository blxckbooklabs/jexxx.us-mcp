import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_API_BASE_URL = "https://api.jexxx.us";
const DEFAULT_CREDENTIALS_PATH = path.join(os.homedir(), ".jexxxus", "credentials.json");

export type AuthSource = "env" | "credentials-file" | "none";

export interface ServerConfig {
  apiBaseUrl: string;
  accessToken: string | null;
  credentialsPath: string;
  authSource: AuthSource;
  allowUnconfirmedDestructive: boolean;
}

function isHttpsUrl(value: string): boolean {
  try {
    const u = new URL(value);
    return u.protocol === "https:";
  } catch {
    return false;
  }
}

const SAFE_HOSTNAME_RE = /^[a-z0-9.-]+$/i;

function normalizeBaseUrl(value: string | undefined): string {
  const raw = (value ?? "").trim() || DEFAULT_API_BASE_URL;
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  const url = new URL(withScheme);
  if (url.username || url.password) {
    throw new Error("JEXXXUS_API_BASE_URL must not contain embedded credentials.");
  }
  const host = url.hostname.toLowerCase();
  if (!SAFE_HOSTNAME_RE.test(host)) {
    throw new Error("JEXXXUS_API_BASE_URL contains an invalid hostname.");
  }
  const isLocal = host === "localhost" || host === "127.0.0.1";
  const isJexxxus = host === "jexxx.us" || host.endsWith(".jexxx.us");
  if (!isJexxxus && !isLocal) {
    throw new Error(
      `JEXXXUS_API_BASE_URL must be an https://*.jexxx.us host (or localhost/127.0.0.1 for dev); got ${host}.`,
    );
  }
  if (url.protocol !== "https:" && !isLocal) {
    throw new Error(
      `JEXXXUS_API_BASE_URL must be https (got ${url.protocol}//${url.host}). Use https://api.jexxx.us or http://localhost for local dev.`,
    );
  }
  url.pathname = url.pathname.replace(/\/+$/, "") || "/";
  url.search = "";
  url.hash = "";
  return url.origin + (url.pathname === "/" ? "" : url.pathname);
}

function readTokenFromCredentialsFile(filePath: string): string | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, "utf-8");
    const data = JSON.parse(raw) as {
      accessToken?: unknown;
      credentials?: { accessToken?: unknown };
    };
    const direct = typeof data.accessToken === "string" ? data.accessToken.trim() : "";
    if (direct) return direct;
    const nested =
      data.credentials && typeof data.credentials.accessToken === "string"
        ? data.credentials.accessToken.trim()
        : "";
    return nested || null;
  } catch {
    // Never surface file contents/parse details; absence is safe fallback.
    return null;
  }
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const apiBaseUrl = normalizeBaseUrl(env.JEXXXUS_API_BASE_URL);
  const credentialsPath =
    (env.JEXXXUS_CREDENTIALS_PATH ?? "").trim() || DEFAULT_CREDENTIALS_PATH;
  const envToken = (env.JEXXXUS_ACCESS_TOKEN ?? "").trim();
  const fileToken = envToken ? null : readTokenFromCredentialsFile(credentialsPath);
  const accessToken = envToken || fileToken || null;
  const authSource: AuthSource = envToken
    ? "env"
    : fileToken
      ? "credentials-file"
      : "none";
  const allowUnconfirmedDestructive =
    (env.JEXXXUS_ALLOW_UNCONFIRMED_DESTRUCTIVE ?? "").trim().toLowerCase() === "true" &&
    (env.JEXXXUS_CONFIRM_BYPASS_ACK ?? "").trim() === "I_ACCEPT_UNCONFIRMED_DESTRUCTIVE";

  return { apiBaseUrl, accessToken, credentialsPath, authSource, allowUnconfirmedDestructive };
}

export function redactForLog(config: ServerConfig) {
  return {
    apiBaseUrl: config.apiBaseUrl,
    authSource: config.authSource,
    hasAccessToken: Boolean(config.accessToken),
    credentialsPath: config.credentialsPath.replace(os.homedir(), "~"),
    allowUnconfirmedDestructive: config.allowUnconfirmedDestructive,
  };
}

export function assertSafeBaseUrl(url: string): void {
  normalizeBaseUrl(url);
}
