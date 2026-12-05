// Keeps `cloudflared` + a dedicated `dsh web` alive and tells the Worker where they are.
//   cloudflared quick tunnel -> dsh web (--trusted-host <tunnel host>) -> PUT <worker>/__admin/tunnel {url, token}
// Config: ~/.dsh-remote/secrets.json {"workerUrl","adminKey"} (or env DSH_WORKER_URL / DSH_ADMIN_KEY). Never committed.
// Test overrides: DSH_CMD / CLOUDFLARED_CMD = JSON arrays, DSH_PORT, HEARTBEAT_MS, CHECK_MS.
import { spawn, execFileSync } from "node:child_process";
import { readFileSync, appendFileSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const HOME = join(homedir(), ".dsh-remote");
const PORT = process.env.DSH_PORT || "3098";
const HEARTBEAT_MS = Number(process.env.HEARTBEAT_MS || 30_000);
const CHECK_MS = Number(process.env.CHECK_MS || 5_000);
const DSH_CMD = process.env.DSH_CMD
  ? JSON.parse(process.env.DSH_CMD)
  : ["cmd.exe", "/c", join(process.env.LOCALAPPDATA || "", "Programs", "DeepSeek Harness", "resources", "runtime", "cli", "bin", "dsh.cmd")];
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

const URL_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/;
const TOKEN_RE = /^dsh web: https?:\/\/[^\s?]+\?token=([A-Za-z0-9_-]+)\r?\n/m; // needs the line break: a half-written token never matches

let tunnel = null, dsh = null;
let state = { url: null, token: null, pushed: false };

function killTree(p) {
  if (!p || p.exitCode !== null) return;
  try { process.platform === "win32" ? execFileSync("taskkill", ["/pid", String(p.pid), "/t", "/f"], { stdio: "ignore" }) : p.kill("SIGKILL"); } catch {}
}
function watch(p, onText) {
  let buf = "";
  const feed = (c) => { buf += String(c); if (buf.length > 20_000) buf = buf.slice(-10_000); onText(buf); };
  p.stdout.on("data", feed);
  p.stderr.on("data", feed);
}

function startTunnel() {
  state = { url: null, token: null, pushed: false };
  const p = spawn(CF_CMD[0], [...CF_CMD.slice(1), "tunnel", "--no-autoupdate", "--http-host-header", `127.0.0.1:${PORT}`, "--url", `http://127.0.0.1:${PORT}`], { windowsHide: true });
  tunnel = p;
  watch(p, (t) => {
    const m = t.match(URL_RE);
    if (m && !state.url && tunnel === p) { state.url = m[0]; log("[tunnel]", state.url); startDsh(); }
  });
  p.on("exit", (c) => { log("[tunnel] exited", c); if (tunnel === p) { tunnel = null; killTree(dsh); dsh = null; } });
  p.on("error", (e) => log("[tunnel] error", e.message));
}

function startDsh() {
  state.token = null;
  state.pushed = false;
  const p = spawn(DSH_CMD[0], [...DSH_CMD.slice(1), "--profile", "web", "--no-open", "--port", PORT], { windowsHide: true });
  dsh = p;
  watch(p, (t) => {
    const m = t.match(TOKEN_RE);
    if (m && !state.token && dsh === p) { state.token = m[1]; log("[dsh] token received"); push(); }
  });
  p.on("exit", (c) => { log("[dsh] exited", c); if (dsh === p) dsh = null; });
  p.on("error", (e) => log("[dsh] error", e.message));
}

async function push() {
  if (!state.url || !state.token) return;
  try {
    const r = await fetch(`${cfg.workerUrl.replace(/\/$/, "")}/__admin/tunnel`, {
      method: "PUT",
      headers: { authorization: `Bearer ${cfg.adminKey}`, "content-type": "application/json" },
      body: JSON.stringify({ url: state.url, token: state.token, authority: `127.0.0.1:${PORT}` }),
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
  else if (state.url && !dsh) startDsh(); // dsh died alone: same host, new token
  else if (!state.pushed) push(); // retry until the Worker accepted it
}, CHECK_MS);
setInterval(push, HEARTBEAT_MS);
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => { killTree(dsh); killTree(tunnel); process.exit(0); });
process.on("exit", () => { killTree(dsh); killTree(tunnel); });
