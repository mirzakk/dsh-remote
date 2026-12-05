import { test } from "node:test";
import assert from "node:assert/strict";
import { createHandler } from "../src/index.js";

const enc = new TextEncoder();
const sha = async (s) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)))].map((b) => b.toString(16).padStart(2, "0")).join("");

function kv() {
  const m = new Map();
  return { get: async (k) => m.get(k) ?? null, put: async (k, v) => void m.set(k, v), delete: async (k) => void m.delete(k), m };
}
async function setup({ upstream } = {}) {
  const KEY = "device-key-for-tests";
  const env = { STATE: kv(), ADMIN_KEY: "admin-secret", COOKIE_SECRET: "cookie-secret", DEVICE_KEY_HASHES: JSON.stringify([await sha(KEY)]), PAGES_ORIGIN: "https://pages.example" };
  const calls = [];
  let t = 1_000_000;
  const fetchImpl = async (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    calls.push(req);
    return upstream(req, calls);
  };
  const handle = createHandler({ fetchImpl, now: () => t });
  const call = (path, init = {}) => handle(new Request("https://dsh.example" + path, init), env);
  return { env, call, calls, KEY, tick: (ms) => (t += ms) };
}
const dshUpstream = ({ validCookie = "dsh-auth-x=ok" } = {}) => async (req) => {
  const u = new URL(req.url);
  if (u.searchParams.get("token") === "tok") return new Response(null, { status: 303, headers: { "set-cookie": `${validCookie}; HttpOnly`, location: "./" } });
  if (!(req.headers.get("cookie") || "").includes(validCookie)) return new Response("dsh web authentication required", { status: 401 });
  if (u.pathname === "/redir") return new Response(null, { status: 302, headers: { location: "https://t1.trycloudflare.com/next" } });
  return new Response("DSH-UI", { status: 200, headers: { "set-cookie": "leak=1" } });
};
const publish = (s, over = {}) => s.call("/__admin/tunnel", { method: "PUT", headers: { authorization: "Bearer admin-secret" }, body: JSON.stringify({ url: "https://t1.trycloudflare.com", token: "tok", ...over }) });
async function enroll(s) {
  const r = await s.call("/__login", { method: "POST", body: new URLSearchParams({ k: s.KEY }) });
  return r.headers.get("set-cookie").split(";")[0];
}

test("no cookie -> 401 and nothing reaches upstream", async () => {
  const s = await setup({ upstream: dshUpstream() });
  await publish(s);
  const r = await s.call("/");
  assert.equal(r.status, 401);
  assert.equal(s.calls.length, 0);
  assert.ok(!(await r.text()).includes("DSH-UI"));
});

test("wrong key -> 401; 11th failure -> 429", async () => {
  const s = await setup({ upstream: dshUpstream() });
  const bad = () => s.call("/__login", { method: "POST", body: new URLSearchParams({ k: "nope" }), headers: { "cf-connecting-ip": "1.2.3.4" } });
  for (let i = 0; i < 10; i++) assert.equal((await bad()).status, 401);
  assert.equal((await bad()).status, 429);
});

test("right key -> cookie (HttpOnly, Secure, Lax) and key not in redirect", async () => {
  const s = await setup({ upstream: dshUpstream() });
  const r = await s.call("/__login", { method: "POST", body: new URLSearchParams({ k: s.KEY }) });
  assert.equal(r.status, 303);
  assert.equal(r.headers.get("location"), "/");
  const c = r.headers.get("set-cookie");
  assert.match(c, /HttpOnly/);
  assert.match(c, /Secure/);
  assert.match(c, /SameSite=Lax/);
  assert.ok(!c.includes(s.KEY));
});

test("proxy: logs in upstream with token, injects DSH cookie, strips Set-Cookie, rewrites Origin", async () => {
  const s = await setup({ upstream: dshUpstream() });
  await publish(s);
  const cookie = await enroll(s);
  const r = await s.call("/api/x?y=1", { headers: { cookie, origin: "https://dsh.example", referer: "https://dsh.example/a" } });
  assert.equal(r.status, 200);
  assert.equal(await r.text(), "DSH-UI");
  assert.equal(r.headers.get("set-cookie"), null);
  const last = s.calls.at(-1);
  assert.equal(last.url, "https://t1.trycloudflare.com/api/x?y=1");
  assert.equal(last.headers.get("origin"), "https://t1.trycloudflare.com");
  assert.equal(last.headers.get("cookie"), "dsh-auth-x=ok");
  assert.ok(!last.headers.get("cookie").includes("dsh_dev"));
});

test("upstream 401 (DSH restarted) -> re-login once and retry, POST body preserved", async () => {
  let valid = "old=1";
  const s = await setup({ upstream: async (req) => {
    const u = new URL(req.url);
    if (u.searchParams.get("token") === "tok2") { valid = "new=1"; return new Response(null, { status: 303, headers: { "set-cookie": "new=1" } }); }
    if (u.searchParams.get("token") === "tok") return new Response(null, { status: 303, headers: { "set-cookie": "old=1" } });
    if (!(req.headers.get("cookie") || "").includes(valid)) return new Response("no", { status: 401 });
    return new Response("body:" + (await req.text()), { status: 200 });
  } });
  await publish(s);
  const cookie = await enroll(s);
  assert.equal(await (await s.call("/a", { method: "POST", body: "one", headers: { cookie } })).text(), "body:one");
  await publish(s, { token: "tok2" }); // dsh web restarted with a new token
  const r = await s.call("/a", { method: "POST", body: "two", headers: { cookie } });
  assert.equal(await r.text(), "body:two");
});

test("tunnel Location is rewritten to the Worker host", async () => {
  const s = await setup({ upstream: dshUpstream() });
  await publish(s);
  const cookie = await enroll(s);
  const r = await s.call("/redir", { headers: { cookie } });
  assert.equal(r.status, 302);
  assert.equal(r.headers.get("location"), "https://dsh.example/next");
});

test("no tunnel published -> 503 offline; /__status offline", async () => {
  const s = await setup({ upstream: dshUpstream() });
  const cookie = await enroll(s);
  assert.equal((await s.call("/", { headers: { cookie } })).status, 503);
  const st = await (await s.call("/__status")).json();
  assert.equal(st.online, false);
});

test("/__status online only while heartbeat is fresh; CORS limited to Pages; no secrets", async () => {
  const s = await setup({ upstream: dshUpstream() });
  await publish(s);
  let r = await s.call("/__status");
  assert.equal(r.headers.get("access-control-allow-origin"), "https://pages.example");
  const txt = JSON.stringify(await r.json());
  assert.ok(txt.includes('"online":true'));
  assert.ok(!txt.includes("tok") && !txt.includes("trycloudflare"));
  s.tick(121_000);
  assert.equal((await (await s.call("/__status")).json()).online, false);
});

test("upstream unreachable -> 503 page, not an exception", async () => {
  const s = await setup({ upstream: async () => { throw new Error("boom"); } });
  await publish(s);
  const cookie = await enroll(s);
  assert.equal((await s.call("/", { headers: { cookie } })).status, 503);
});

test("admin: unauthorized 401; bad url 400; non-trycloudflare url rejected", async () => {
  const s = await setup({ upstream: dshUpstream() });
  assert.equal((await s.call("/__admin/tunnel", { method: "PUT", body: "{}" })).status, 401);
  assert.equal((await publish(s, { url: "https://evil.example.com" })).status, 400);
  assert.equal((await publish(s, { token: "" })).status, 400);
});

test("revoke invalidates existing cookies; removing a key hash does too; logout clears", async () => {
  const s = await setup({ upstream: dshUpstream() });
  await publish(s);
  const cookie = await enroll(s);
  assert.equal((await s.call("/", { headers: { cookie } })).status, 200);
  s.tick(5000);
  const rv = await s.call("/__admin/revoke", { method: "POST", headers: { authorization: "Bearer admin-secret" } });
  assert.equal(rv.status, 200);
  assert.equal((await s.call("/", { headers: { cookie } })).status, 401);
  const s2 = await setup({ upstream: dshUpstream() });
  await publish(s2);
  const c2 = await enroll(s2);
  s2.env.DEVICE_KEY_HASHES = "[]";
  assert.equal((await s2.call("/", { headers: { cookie: c2 } })).status, 401);
  assert.match((await s2.call("/__logout")).headers.get("set-cookie"), /Max-Age=0/);
});

test("tampered or expired cookie -> 401", async () => {
  const s = await setup({ upstream: dshUpstream() });
  await publish(s);
  const cookie = await enroll(s);
  assert.equal((await s.call("/", { headers: { cookie: cookie.slice(0, -2) + "00" } })).status, 401);
  s.tick(91 * 86400 * 1000);
  assert.equal((await s.call("/", { headers: { cookie } })).status, 401);
});
