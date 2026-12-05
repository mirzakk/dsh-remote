import { test } from "node:test";
import assert from "node:assert/strict";
import { createHandler } from "../src/index.js";

const enc = new TextEncoder();
const sha = async (s) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)))].map((b) => b.toString(16).padStart(2, "0")).join("");

function kv() {
  const m = new Map();
  return { get: async (k) => m.get(k) ?? null, put: async (k, v) => void m.set(k, v), delete: async (k) => void m.delete(k), m };
}
async function setup({ relay = async () => new Response("DSH-UI") } = {}) {
  const KEY = "device-key-for-tests";
  const seen = [];
  let online = true;
  const RELAY = { idFromName: () => "id", get: () => ({ fetch: async (req) => { req = new Request(req); const u = new URL(req.url); if (u.pathname === "/__relay_status") return Response.json({ online }); seen.push(req); return relay(req); } }) };
  const env = { STATE: kv(), RELAY, ADMIN_KEY: "admin-secret", COOKIE_SECRET: "cookie-secret", DEVICE_KEY_HASHES: JSON.stringify([await sha(KEY)]), PAGES_ORIGIN: "https://pages.example" };
  let t = 1_000_000;
  const handle = createHandler({ now: () => t });
  const call = (path, init = {}) => handle(new Request("https://dsh.example" + path, init), env);
  return { env, call, seen, KEY, tick: (ms) => (t += ms), setOnline: (v) => (online = v) };
}
async function enroll(s) {
  const r = await s.call("/__login", { method: "POST", body: new URLSearchParams({ k: s.KEY }) });
  return r.headers.get("set-cookie").split(";")[0];
}

test("no cookie -> 401 and nothing reaches the relay", async () => {
  const s = await setup();
  const r = await s.call("/");
  assert.equal(r.status, 401);
  assert.equal(s.seen.length, 0);
  assert.ok(!(await r.text()).includes("DSH-UI"));
});

test("wrong key -> 401; 11th failure -> 429", async () => {
  const s = await setup();
  const bad = () => s.call("/__login", { method: "POST", body: new URLSearchParams({ k: "nope" }), headers: { "cf-connecting-ip": "1.2.3.4" } });
  for (let i = 0; i < 10; i++) assert.equal((await bad()).status, 401);
  assert.equal((await bad()).status, 429);
});

test("right key -> cookie (HttpOnly, Secure, Lax) and key not in redirect", async () => {
  const s = await setup();
  const r = await s.call("/__login", { method: "POST", body: new URLSearchParams({ k: s.KEY }) });
  assert.equal(r.status, 303);
  assert.equal(r.headers.get("location"), "/");
  const c = r.headers.get("set-cookie");
  assert.match(c, /HttpOnly/);
  assert.match(c, /Secure/);
  assert.match(c, /SameSite=Lax/);
  assert.ok(!c.includes(s.KEY));
});

test("enrolled device reaches the relay; browser cookie is the device cookie only", async () => {
  const s = await setup();
  const cookie = await enroll(s);
  const r = await s.call("/api/x?y=1", { headers: { cookie } });
  assert.equal(await r.text(), "DSH-UI");
  assert.equal(new URL(s.seen[0].url).pathname, "/api/x");
});

test("/__status reflects relay; CORS limited to Pages; no secrets", async () => {
  const s = await setup();
  const r = await s.call("/__status");
  assert.equal(r.headers.get("access-control-allow-origin"), "https://pages.example");
  assert.deepEqual(await r.json(), { online: true });
  s.setOnline(false);
  assert.deepEqual(await (await s.call("/__status")).json(), { online: false });
});

test("relay without agent answers 503 page (via handler passthrough)", async () => {
  const s = await setup({ relay: async () => new Response("off", { status: 503 }) });
  const cookie = await enroll(s);
  assert.equal((await s.call("/", { headers: { cookie } })).status, 503);
});

test("admin: tunnel endpoint gone; unauthorized 401", async () => {
  const s = await setup();
  assert.equal((await s.call("/__admin/revoke", { method: "POST" })).status, 401);
  assert.equal((await s.call("/__admin/tunnel", { method: "PUT", headers: { authorization: "Bearer admin-secret" }, body: "{}" })).status, 404);
});

test("revoke invalidates existing cookies; removing a key hash does too; logout clears", async () => {
  const s = await setup();
  const cookie = await enroll(s);
  assert.equal((await s.call("/", { headers: { cookie } })).status, 200);
  s.tick(5000);
  assert.equal((await s.call("/__admin/revoke", { method: "POST", headers: { authorization: "Bearer admin-secret" } })).status, 200);
  assert.equal((await s.call("/", { headers: { cookie } })).status, 401);
  const s2 = await setup();
  const c2 = await enroll(s2);
  s2.env.DEVICE_KEY_HASHES = "[]";
  assert.equal((await s2.call("/", { headers: { cookie: c2 } })).status, 401);
  assert.match((await s2.call("/__logout")).headers.get("set-cookie"), /Max-Age=0/);
});

test("tampered or expired cookie -> 401", async () => {
  const s = await setup();
  const cookie = await enroll(s);
  assert.equal((await s.call("/", { headers: { cookie: cookie.slice(0, -2) + "00" } })).status, 401);
  s.tick(91 * 86400 * 1000);
  assert.equal((await s.call("/", { headers: { cookie } })).status, 401);
});
