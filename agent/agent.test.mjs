// E2E: real Worker (wrangler dev, local DO) <-ws- real agent -> fake DSH host. Needs `ws` and wrangler (worker/ devDependency).
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import WebSocket, { WebSocketServer } from "ws";

const here = dirname(fileURLToPath(import.meta.url));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (fn, ms = 30000) => { const end = Date.now() + ms; while (Date.now() < end) { try { const v = await fn(); if (v) return v; } catch {} await wait(150); } throw new Error("timeout"); };
const freePort = () => new Promise((r) => { const s = net.createServer().listen(0, () => { const p = s.address().port; s.close(() => r(p)); }); });
const kill = (p) => { try { execFileSync("taskkill", ["/pid", String(p.pid), "/t", "/f"], { stdio: "ignore" }); } catch {} };
const SECRET = Buffer.alloc(32, 7).toString("base64url");

test("Worker <-> agent relay: HTTP, SSE, POST body, WebSocket, offline, reconnect", async () => {
  const dir = mkdtempSync(join(tmpdir(), "relay-"));
  mkdirSync(join(dir, ".dsh"));
  writeFileSync(join(dir, ".dsh", ".credentials.yaml"), `records:\n  client-connection/browser-session:\n    payload:\n      secret: ${SECRET}\n`);
  const KEY = "dev-key";
  const wPort = await freePort(), hPort = await freePort();
  const authority = `127.0.0.1:${hPort}`;
  const cookieOk = (c) => /^dsh-auth-[A-Za-z0-9_-]+=v1\.[^.]+\.[^.]+$/.test(c || "");
  const seen = [];
  const host = http.createServer((req, res) => {
    seen.push({ host: req.headers.host, origin: req.headers.origin, cookie: req.headers.cookie, enc: req.headers["accept-encoding"] });
    if (req.headers.host !== authority || !cookieOk(req.headers.cookie)) { res.writeHead(401); return res.end("no"); }
    if (req.url === "/sse") { res.writeHead(200, { "content-type": "text/event-stream", "set-cookie": "leak=1" }); let i = 0; const t = setInterval(() => { res.write(`data: ${++i}\n\n`); if (i === 3) { clearInterval(t); res.end(); } }, 100); return; }
    if (req.url === "/redir") { res.writeHead(302, { location: `http://${authority}/next` }); return res.end(); }
    let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => { res.writeHead(200, { "x-m": req.method }); res.end("UI:" + req.url + ":" + b); });
  });
  const wss = new WebSocketServer({ noServer: true });
  host.on("upgrade", (req, sock, head) => {
    if (req.headers.host !== authority || !cookieOk(req.headers.cookie) || req.headers.origin !== `http://${authority}`) { sock.destroy(); return; }
    wss.handleUpgrade(req, sock, head, (ws) => { ws.on("message", (d, bin) => ws.send(bin ? d : "echo:" + d, { binary: bin })); });
  });
  await new Promise((r) => host.listen(hPort, "127.0.0.1", r));

  writeFileSync(join(here, "..", "worker", ".dev.vars"), `ADMIN_KEY=ADM\nCOOKIE_SECRET=cs\nDEVICE_KEY_HASHES=${JSON.stringify([createHash("sha256").update(KEY).digest("hex")])}\nPAGES_ORIGIN=https://p.example\n`);
  const wr = spawn("npx.cmd", ["wrangler", "dev", "--port", String(wPort), "--persist-to", join(dir, "state")], { cwd: join(here, "..", "worker"), shell: true, stdio: "ignore" });
  const base = `http://127.0.0.1:${wPort}`;
  let ag;
  const startAgent = () => (ag = spawn(process.execPath, [join(here, "agent.mjs")], { env: { ...process.env, DSH_WORKER_URL: base, DSH_ADMIN_KEY: "ADM", DSH_DESKTOP_PORT: String(hPort), HEARTBEAT_MS: "500", USERPROFILE: dir, HOME: dir }, stdio: "ignore" }));
  try {
    await until(async () => (await fetch(base + "/__status")).ok);
    assert.equal((await (await fetch(base + "/__status")).json()).online, false, "no agent yet");
    const login = await fetch(base + "/__login", { method: "POST", body: new URLSearchParams({ k: KEY }), redirect: "manual" });
    const cookie = login.headers.get("set-cookie").split(";")[0].replace("; Secure", "");
    const h = { cookie };
    assert.equal((await fetch(base + "/", { headers: h })).status, 503, "offline page while agent absent");

    startAgent();
    await until(async () => (await (await fetch(base + "/__status")).json()).online);

    let r = await fetch(base + "/hello?a=1", { headers: { ...h, origin: base, "accept-encoding": "gzip" } });
    assert.equal(await r.text(), "UI:/hello?a=1:");
    const last = seen.at(-1);
    assert.equal(last.host, authority);
    assert.equal(last.origin, `http://${authority}`);
    assert.ok(!last.cookie.includes("dsh_dev"), "device cookie never reaches DSH");
    assert.ok(!last.enc);

    r = await fetch(base + "/p", { method: "POST", headers: h, body: "x".repeat(200_000) });
    assert.equal((await r.text()).length, "UI:/p:".length + 200_000, "large POST body intact");

    r = await fetch(base + "/redir", { headers: h, redirect: "manual" });
    assert.equal(r.headers.get("location"), "/next");
    r = await fetch(base + "/sse", { headers: h });
    assert.equal(r.headers.get("set-cookie"), null);
    assert.equal(await r.text(), "data: 1\n\ndata: 2\n\ndata: 3\n\n");

    const ws = new WebSocket(base.replace("http", "ws") + "/api/remote.mux", { headers: { cookie: h.cookie } });
    const got = [];
    await new Promise((res, rej) => { ws.on("open", () => { ws.send("hi"); ws.send(Buffer.from([1, 2, 3])); }); ws.on("message", (d, bin) => { got.push([bin, bin ? [...d] : String(d)]); if (got.length === 2) res(); }); ws.on("error", rej); });
    assert.deepEqual(got, [[false, "echo:hi"], [true, [1, 2, 3]]]);
    ws.close();

    // browser WS without device cookie is refused
    await new Promise((res) => { const w = new WebSocket(base.replace("http", "ws") + "/api/remote.mux"); w.on("unexpected-response", (_q, s) => { assert.equal(s.statusCode, 401); res(); }); w.on("error", res); });

    // desktop app closes -> Worker offline; app returns -> agent reconnects by itself
    host.closeAllConnections?.(); await new Promise((r2) => host.close(r2));
    await until(async () => !(await (await fetch(base + "/__status")).json()).online, 15000);
    await new Promise((r2) => host.listen(hPort, "127.0.0.1", r2));
    await until(async () => (await (await fetch(base + "/__status")).json()).online, 20000);
    assert.equal(await (await fetch(base + "/again", { headers: h })).text(), "UI:/again:");
  } finally {
    ag && kill(ag); kill(wr); host.close(); host.closeAllConnections?.();
    rmSync(join(here, "..", "worker", ".dev.vars"), { force: true });
  }
});
