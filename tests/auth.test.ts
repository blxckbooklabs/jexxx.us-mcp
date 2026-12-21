import test from "node:test";
import assert from "node:assert/strict";
import { getSecureBaseUrl } from "../src/auth.ts";

test("getSecureBaseUrl defaults to https://secure.jexxx.us", () => {
  assert.equal(getSecureBaseUrl({}), "https://secure.jexxx.us");
});

test("getSecureBaseUrl allows *.jexxx.us over https", () => {
  assert.equal(
    getSecureBaseUrl({ JEXXXUS_SECURE_URL: "https://auth.jexxx.us/path" }),
    "https://auth.jexxx.us",
  );
});

test("getSecureBaseUrl allows http://localhost for dev", () => {
  assert.equal(
    getSecureBaseUrl({ JEXXXUS_SECURE_URL: "http://localhost:3001" }),
    "http://localhost:3001",
  );
});

test("getSecureBaseUrl rejects arbitrary external origins", () => {
  assert.throws(() => getSecureBaseUrl({ JEXXXUS_SECURE_URL: "https://evil.example.com" }));
  assert.throws(() => getSecureBaseUrl({ JEXXXUS_SECURE_URL: "https://eviljexxx.us" }));
});

test("getSecureBaseUrl rejects shell metacharacters in hostname", () => {
  assert.throws(() => getSecureBaseUrl({ JEXXXUS_SECURE_URL: "https://ev$(id).jexxx.us" }));
  assert.throws(() => getSecureBaseUrl({ JEXXXUS_SECURE_URL: "https://ev`id`.jexxx.us" }));
});
