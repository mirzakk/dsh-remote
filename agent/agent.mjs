// PC side of the relay: dials OUT to the Cloudflare Worker (no tunnel, no inbound port) and serves its requests
// from the running DSH desktop host on 127.0.0.1:<DSH_DESKTOP_PORT>, so the desktop window and the remote browser share one runtime.
// The host's cookie is signed locally with its own browser-session secret; the secret never leaves this machine.
// Config: ~/.dsh-remote/secrets.json {"workerUrl","adminKey"} (or env DSH_WORKER_URL / DSH_ADMIN_KEY). Never committed.
import http from "node:http";
import net from "node:net";
import WebSocket from "ws";
import { readFileSync, appendFileSync, mkdirSync } from "node:fs";
import { createHmac, createHash } from "node:crypto";
import { homedir } from "node:os";
import { join } from "node:path";

const HOME = join(homedir(), ".dsh-remote");
const PORT = Number(process.env.DSH_DESKTOP_PORT || 3099);
const AUTHORITY = `127.0.0.1:${PORT}`;
const COOKIE_TTL_MS = 12 * 3600_000;
const HB_MS = Number(process.env.HEARTBEAT_MS || 20_000);

let cfg = { workerUrl: process.env.DSH_WORKER_URL, adminKey: process.env.DSH_ADMIN_KEY };
if (!cfg.workerUrl || !cfg.adminKey) {
  try { cfg = { ...JSON.parse(readFileSync(join(HOME, "secrets.json"), "utf8")), ...Object.fromEntries(Object.entries(cfg).filter(([, v]) => v)) }; } catch {}
}
if (!cfg.workerUrl || !cfg.adminKey) { console.error("workerUrl/adminKey missing (~/.dsh-remote/secrets.json)"); process.exit(2); }
const WS_URL = cfg.workerUrl.replace(/\/$/, "").replace(/^http/, "ws") + "/__agent";

mkdirSync(HOME, { recursive: true });
const log = (...a) => {
  const line = `${new Date().toISOString()} ${a.join(" ")}`;
  console.log(line);
  try { appendFileSync(join(HOME, "agent.log"), line + "\n"); } catch {}
};

const b64u = (b) => Buffer.from(b).toString("base64url");
function readSecret() {
  const y = readFileSync(join(homedir(), ".dsh", ".credentials.yaml"), "utf8");
  const m = y.match(/client-connection\/browser-session:[\s\S]*?secret:\s*([A-Za-z0-9_-]+)/);
  if (!m) throw new Error("browser-session secret not found");
  return Buffer.from(m[1], "base64url");
}
// Same format as dsh-client-connection BrowserAuth: v1.<b64u(json)>.<b64u(hmac-sha256(secret, body))>, name bound to the authority.
function hostCookie() {
  const now = Date.now();
  const body = b64u(JSON.stringify({ version: 1, authority: AUTHORITY, issuedAt: now, expiresAt: now + COOKIE_TTL_MS }));
  const sig = b64u(createHmac("sha256", readSecret()).update(body).digest());
  return `dsh-auth-${b64u(createHash("sha256").update(AUTHORITY).digest())}=v1.${body}.${sig}`;
}
const hostUp = () => new Promise((res) => {
  const s = net.connect({ host: "127.0.0.1", port: PORT, timeout: 1500 });
  s.on("connect", () => { s.destroy(); res(true); });
  s.on("error", () => res(false));
  s.on("timeout", () => { s.destroy(); res(false); });
});

const DROP_REQ = /^(origin|host|connection|upgrade|content-length|accept-encoding|cookie|transfer-encoding|sec-websocket-.*)$/i;
function localHeaders(list) {
  const h = {};
  for (const [k, v] of list) {
    if (DROP_REQ.test(k)) continue;
    h[k] = k === "referer" ? `http://${AUTHORITY}/` : v;
  }
  h.origin = `http://${AUTHORITY}`; // DSH trusts only a loopback-authority Origin for /api, even if the browser sent none
  h.host = AUTHORITY;
  h.cookie = hostCookie();
  return h;
}
const DROP_RES = /^(set-cookie|connection|keep-alive|transfer-encoding|content-length)$/i;

function connect(onGone) {
  const sock = new WebSocket(WS_URL);
  const reqs = new Map();
  const wss = new Map();
  const send = (m) => { if (sock.readyState === WebSocket.OPEN) sock.send(JSON.stringify(m)); };
  let last = Date.now();
  let hb;

  sock.on("open", () => send({ t: "auth", key: cfg.adminKey }));
  sock.on("message", (data) => {
    last = Date.now();
    let m; try { m = JSON.parse(String(data)); } catch { return; }
    if (m.t === "ok") { log("[relay] connected"); hb = setInterval(() => { send({ t: "hb" }); if (Date.now() - last > HB_MS * 3) sock.terminate(); }, HB_MS); send({ t: "hb" }); }
    else if (m.t === "req") doRequest(m);
    else if (m.t === "abort") reqs.get(m.id)?.destroy();
    else if (m.t === "wsopen") doWsOpen(m);
    else if (m.t === "wsmsg") { const w = wss.get(m.id); if (w?.readyState === WebSocket.OPEN) w.send(m.bin ? Buffer.from(m.d, "base64") : m.d, { binary: !!m.bin }); }
    else if (m.t === "wsclose") { const w = wss.get(m.id); wss.delete(m.id); try { w?.close(m.code === 1000 || (m.code >= 3000 && m.code <= 4999) ? m.code : 1000); } catch {} }
  });

  function doRequest(m) {
    let r;
    try {
      r = http.request({ host: "127.0.0.1", port: PORT, method: m.method, path: m.path, headers: localHeaders(m.headers) }, (res) => {
        const headers = Object.entries(res.headers).filter(([k]) => !DROP_RES.test(k)).map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : String(v)]);
        for (const h of headers) if (h[0] === "location" && h[1].startsWith(`http://${AUTHORITY}`)) h[1] = h[1].slice(`http://${AUTHORITY}`.length) || "/";
        send({ t: "res", id: m.id, status: res.statusCode, headers });
        res.on("data", (c) => { for (let i = 0; i < c.length; i += 48 * 1024) send({ t: "chunk", id: m.id, b: c.subarray(i, i + 48 * 1024).toString("base64") }); });
        res.on("end", () => { reqs.delete(m.id); send({ t: "end", id: m.id }); });
        res.on("error", () => { reqs.delete(m.id); send({ t: "err", id: m.id, msg: "upstream" }); });
      });
    } catch (e) { send({ t: "err", id: m.id, msg: e.message }); return; }
    reqs.set(m.id, r);
    r.on("error", (e) => { reqs.delete(m.id); send({ t: "err", id: m.id, msg: e.code || e.message }); });
    r.end(m.body ? Buffer.from(m.body, "base64") : undefined);
  }

  function doWsOpen(m) {
    let w;
    try { w = new WebSocket(`ws://${AUTHORITY}${m.path}`, m.protocols || [], { headers: localHeaders(m.headers) }); }
    catch { send({ t: "wsfail", id: m.id }); return; }
    wss.set(m.id, w);
    w.on("open", () => send({ t: "wsopened", id: m.id, protocol: w.protocol }));
    w.on("unexpected-response", () => { wss.delete(m.id); send({ t: "wsfail", id: m.id }); });
    w.on("error", () => { if (w.readyState !== WebSocket.OPEN) { wss.delete(m.id); send({ t: "wsfail", id: m.id }); } });
    w.on("message", (d, isBin) => send({ t: "wsmsg", id: m.id, bin: isBin, d: isBin ? Buffer.from(d).toString("base64") : String(d) }));
    w.on("close", (code, reason) => { if (wss.delete(m.id)) send({ t: "wsclose", id: m.id, code, reason: String(reason) }); });
  }

  sock.on("close", () => {
    clearInterval(hb);
    for (const r of reqs.values()) r.destroy();
    for (const w of wss.values()) try { w.terminate(); } catch {}
    onGone();
  });
  sock.on("error", (e) => log("[relay] error", e.message));
  return sock;
}

// Stay connected only while the desktop host is up, so the Worker reports "offline" when the app is closed.
let sock = null, backoff = 1000;
setInterval(async () => {
  const up = await hostUp();
  if (!up && sock) { log("[host] desktop host is DOWN - disconnecting"); sock.close(); return; }
  if (up && !sock) {
    sock = connect(() => { sock = null; backoff = Math.min(backoff * 2, 30_000); });
    sock.once("open", () => { backoff = 1000; });
  }
}, 2000);
process.on("uncaughtException", (e) => log("[fatal]", e.stack || e.message));
