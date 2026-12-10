import test from "node:test";
import assert from "node:assert/strict";
import { JexxxusApiClient } from "../src/api-client.ts";

test("executeTool omits confirm when false", async () => {
  const calls: any[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url: any, init: any) => {
    calls.push({ url: String(url), init });
    return new Response(JSON.stringify({ ok: true, tool: "bible_query", result: "ok" }), { status: 200 });
  };
  try {
    const client = new JexxxusApiClient({ apiBaseUrl: "https://api.jexxx.us", accessToken: "t" });
    await client.executeTool("bible_query", { action: "aeo" });
    const body = JSON.parse(calls[0].init.body);
    assert.equal(body.tool, "bible_query");
    assert.equal("confirm" in body, false);
  } finally {
    globalThis.fetch = original;
  }
});

test("executeTool includes confirm when true", async () => {
  const calls: any[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (_url: any, init: any) => {
    calls.push(init);
    return new Response(JSON.stringify({ ok: true, tool: "x", result: "ok" }), { status: 200 });
  };
  try {
    const client = new JexxxusApiClient({ apiBaseUrl: "https://api.jexxx.us", accessToken: "t" });
    await client.executeTool("send_notification", { message: "hi" }, true);
    const body = JSON.parse(calls[0].body);
    assert.equal(body.confirm, true);
  } finally {
    globalThis.fetch = original;
  }
});
