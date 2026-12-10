import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../src/config.ts";

test("loadConfig defaults to https://api.jexxx.us and no token", () => {
  const cfg = loadConfig({ JEXXXUS_CREDENTIALS_PATH: "/tmp/nope-jexxxus-creds.json" });
  assert.equal(cfg.apiBaseUrl, "https://api.jexxx.us");
  assert.equal(cfg.accessToken, null);
  assert.equal(cfg.authSource, "none");
});

test("loadConfig reads token from env", () => {
  const cfg = loadConfig({ JEXXXUS_ACCESS_TOKEN: "abc123" });
  assert.equal(cfg.accessToken, "abc123");
  assert.equal(cfg.authSource, "env");
});

test("loadConfig reads token from credentials file fallback", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jexxxus-mcp-"));
  const file = path.join(dir, "credentials.json");
  fs.writeFileSync(file, JSON.stringify({ credentials: { accessToken: "from-file" } }));
  const cfg = loadConfig({ JEXXXUS_CREDENTIALS_PATH: file });
  assert.equal(cfg.accessToken, "from-file");
  assert.equal(cfg.authSource, "credentials-file");
});

test("loadConfig rejects non-https non-localhost base URL", () => {
  assert.throws(() => loadConfig({ JEXXXUS_API_BASE_URL: "http://evil.example.com" }));
});

test("loadConfig allows http://localhost for dev", () => {
  const cfg = loadConfig({ JEXXXUS_API_BASE_URL: "http://localhost:8080" });
  assert.ok(cfg.apiBaseUrl.startsWith("http://localhost:8080"));
});
