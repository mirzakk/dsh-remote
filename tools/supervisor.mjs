// Exposes the RUNNING DSH desktop host (the same process the desktop window uses) through a cloudflared
// quick tunnel and tells the Worker where it is, so desktop and remote browser share ONE runtime
// (same sessions, same running agents, live events) -- no second `dsh web` process.
//   cloudflared quick tunnel -> desktop host 127.0.0.1:<DSH_DESKTOP_PORT> ; PUT <worker>/__admin/tunnel {url, authority, cookie}
// The browser cookie is signed locally with the host's own browser-session secret (~/.dsh/.credentials.yaml);
// the secret never leaves this machine, only a short-lived signed cookie goes to the Worker.
// Config: ~/.dsh-remote/secrets.json {"workerUrl","adminKey"} (or env DSH_WORKER_URL / DSH_ADMIN_KEY). Never committed.
// Test overrides: CLOUDFLARED_CMD = JSON array, DSH_DESKTOP_PORT, HEARTBEAT_MS, CHECK_MS.
import { spawn, execFileSync } from "node:child_process";
import { readFileSync, appendFileSync, mkdirSync } from "node:fs";
import { createHmac, createHash } from "node:crypto";
import net from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";

const HOME = join(homedir(), ".dsh-remote");
const PORT = process.env.DSH_DESKTOP_PORT || "3099";
const AUTHORITY = `127.0.0.1:${PORT}`;
const HEARTBEAT_MS = Number(process.env.HEARTBEAT_MS || 30_000);
const CHECK_MS = Number(process.env.CHECK_MS || 5_000);
const COOKIE_TTL_MS = 12 * 3600_000; // host rejects cookies older than its cookieMaxAgeDays; re-signed every heartbeat anyway
const CF_CMD = process.env.CLOUDFLARED_CMD ? JSON.parse(process.env.CLOUDFLARED_CMD) : ["cloudflared"];

let cfg = { workerUrl: process.env.DSH_WORKER_URL, adminKey: process.env.DSH_ADMIN_KEY };
if (!cfg.workerUrl || !cfg.adminKey) {
  try { cfg = { ...JSON.parse(readFileSync(join(HOME, "secrets.json"), "utf8")), ...Object.fromEntries(Object.entries(cfg).filter(([, v]) => v)) }; } catch {}
}
if (!cfg.workerUrl || !cfg.adminKey) { console.error("workerUrl/adminKey missing (~/.dsh-remote/secrets.json)"); process.exit(2); }

mkdirSync(HOME, { recursive: true });
const log = (...a) => {
  const line = `${new Date().toISOString()} ${a.join(" ")}`;
  console.log(line);
  try { appendFileSync(join(HOME, "supervisor.log"), line + "\n"); } catch {}
};

const b64u = (b) => Buffer.from(b).toString("base64").replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
const fromB64u = (s) => Buffer.from(s.replaceAll("-", "+").replaceAll("_", "/"), "base64");

// Same format as dsh-client-connection BrowserAuth: v1.<b64u(json)>.<b64u(hmac-sha256(secret, body))>, cookie name bound to the authority.
function mintCookie(secretB64u, authority, now = Date.now()) {
  const body = b64u(JSON.stringify({ version: 1, authority, issuedAt: now, expiresAt: now + COOKIE_TTL_MS }));
  const sig = b64u(createHmac("sha256", fromB64u(secretB64u)).update(body).digest());
  return `dsh-auth-${b64u(createHash("sha256").update(authority).digest())}=v1.${body}.${sig}`;
}
function readSecret() {
  const y = readFileSync(join(homedir(), ".dsh", ".credentials.yaml"), "utf8");
  const m = y.match(/client-connection\/browser-session:[\s\S]*?secret:\s*([A-Za-z0-9_-]+)/);
  if (!m) throw new Error("browser-session secret not found");
  return m[1];
}
const hostUp = () => new Promise((res) => {
  const s = net.connect({ host: "127.0.0.1", port: Number(PORT), timeout: 1500 });
  s.on("connect", () => { s.destroy(); res(true); });
  s.on("error", () => res(false));
  s.on("timeout", () => { s.destroy(); res(false); });
});

const URL_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/;
let tunnel = null;
let state = { url: null, pushed: false, hostWasUp: null };

function killTree(p) {
  if (!p || p.exitCode !== null) return;
  try { process.platform === "win32" ? execFileSync("taskkill", ["/pid", String(p.pid), "/t", "/f"], { stdio: "ignore" }) : p.kill("SIGKILL"); } catch {}
}

function startTunnel() {
  state = { url: null, pushed: false, hostWasUp: state.hostWasUp };
  const p = spawn(CF_CMD[0], [...CF_CMD.slice(1), "tunnel", "--no-autoupdate", "--http-host-header", AUTHORITY, "--url", `http://${AUTHORITY}`], { windowsHide: true });
  tunnel = p;
  let buf = "";
  const feed = (c) => {
    buf = (buf + String(c)).slice(-10_000);
    const m = buf.match(URL_RE);
    if (m && !state.url && tunnel === p) { state.url = m[0]; log("[tunnel]", state.url); push(); }
  };
  p.stdout.on("data", feed);
  p.stderr.on("data", feed);
  p.on("exit", (c) => { log("[tunnel] exited", c); if (tunnel === p) tunnel = null; });
  p.on("error", (e) => log("[tunnel] error", e.message));
}

async function push() {
  if (!state.url) return;
  const up = await hostUp();
  if (up !== state.hostWasUp) { log(up ? "[host] desktop host is up" : "[host] desktop host is DOWN (app closed?) - not publishing"); state.hostWasUp = up; }
  if (!up) { state.pushed = false; return; } // no heartbeat -> Worker reports offline after 120 s
  try {
    const r = await fetch(`${cfg.workerUrl.replace(/\/$/, "")}/__admin/tunnel`, {
      method: "PUT",
      headers: { authorization: `Bearer ${cfg.adminKey}`, "content-type": "application/json" },
      body: JSON.stringify({ url: state.url, authority: AUTHORITY, cookie: mintCookie(readSecret(), AUTHORITY) }),
    });
    if (!r.ok) throw new Error(`worker ${r.status}`);
    if (!state.pushed) log("[worker] updated", state.url);
    state.pushed = true;
  } catch (e) {
    state.pushed = false;
    log("[worker] push failed:", e.message);
  }
}

startTunnel();
setInterval(() => {
  if (!tunnel) startTunnel();
  else if (!state.pushed) push(); // retry until the Worker accepted it
}, CHECK_MS);
setInterval(push, HEARTBEAT_MS);
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => { killTree(tunnel); process.exit(0); });
process.on("exit", () => killTree(tunnel));
