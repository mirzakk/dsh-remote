// Starts a temporary cloudflared tunnel to the local DSH web port and publishes its
// URL into the encrypted config.json of this repo (GitHub Pages). Re-publishes when
// the tunnel restarts. Needs: gh (logged in), cloudflared, env DSH_REMOTE_PASSWORD.
// Encrypted mode (DSH_REMOTE_PASSWORD set) keeps the other fields and refuses to run on a wrong password.
import { spawn, execFile } from "node:child_process";
import { readFile, writeFile, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { homedir } from "node:os";
import { decryptCfg, encryptObj } from "./crypto.mjs";

const REPO = process.env.DSH_REMOTE_REPO || "mirzakk/dsh-remote";
const PORT = process.env.DSH_LOCAL_PORT || "3099";
const PASSWORD = process.env.DSH_REMOTE_PASSWORD || "";
const INTERVAL_MS = Number(process.env.DSH_PUBLISH_INTERVAL_SEC || 60) * 1000;
const ITER = 310000;
const URL_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/;

// Without DSH_REMOTE_PASSWORD the config is written in plain JSON (site opens without a password).


function run(cmd, args, input) {
  return new Promise((resolve, reject) => {
    const p = execFile(cmd, args, { maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) reject(new Error(`${cmd} ${args[0]}: ${stderr || err.message}`));
      else resolve(stdout);
    });
    if (input !== undefined) p.stdin.end(input);
  });
}

async function getRemote() {
  const out = await run("gh", ["api", `repos/${REPO}/contents/config.json`]);
  const j = JSON.parse(out);
  return { sha: j.sha, cfg: JSON.parse(Buffer.from(j.content, "base64").toString("utf8")) };
}

async function putRemote(cfg, sha, message) {
  const body = JSON.stringify({ message, content: Buffer.from(JSON.stringify(cfg, null, 2) + "\n").toString("base64"), sha });
  const tmp = join(tmpdir(), `dsh-remote-put-${process.pid}.json`);
  await writeFile(tmp, body);
  try {
    await run("gh", ["api", "-X", "PUT", `repos/${REPO}/contents/config.json`, "--input", tmp]);
  } finally { await unlink(tmp).catch(() => {}); }
}

// DSH refuses tunnel Hosts missing from trustedHosts (403 "forbidden"). Keep the global patch in step;
// shortcut: DSH reads it only at start, so a changed host needs a DSH restart.
async function syncTrustedHost(url) {
  const host = new URL(url).host;
  const file = join(homedir(), ".dsh", "cordis.patch.yml");
  const t = await readFile(file, "utf8");
  const re = /(- id: connection\r?\n\s+name: "@deepseek-ai\/dsh-client-connection"\r?\n\s+config:\r?\n\s+trustedHosts:\r?\n\s+- )\S+/;
  if (!re.test(t) || t.includes(`- ${host}`)) return;
  await writeFile(file, t.replace(re, `$1${host}`));
  console.log(`[trustedHosts] ${host} written; restart DSH to apply`);
}

let publishedUrl = null;
async function publish(url) {
  const { sha, cfg } = await getRemote();
  // Encrypted remote and no password: cannot read it, so it is replaced with the plain config.
  const current = cfg.ct ? (PASSWORD ? await decryptCfg(cfg, PASSWORD) : {}) : cfg;
  await syncTrustedHost(url).catch((e) => console.error("[trustedHosts]", e.message));
  if (current.url === url) { publishedUrl = url; return; }
  const out = PASSWORD ? await encryptObj({ ...current, url }, PASSWORD) : { url, updated: new Date().toISOString() };
  await putRemote(out, sha, `update tunnel config (auto) ${new Date().toISOString()}`);
  publishedUrl = url;
  console.log(`[publish] ${new Date().toISOString()} ${url}`);
}

let tunnel = null;
let tunnelUrl = null;
function startTunnel() {
  tunnelUrl = null;
  const p = spawn("cloudflared", ["tunnel", "--no-autoupdate", "--url", `http://127.0.0.1:${PORT}`], { windowsHide: true });
  const onData = (chunk) => {
    const m = String(chunk).match(URL_RE);
    if (m && !tunnelUrl) {
      tunnelUrl = m[0];
      console.log(`[tunnel] ${tunnelUrl}`);
      publish(tunnelUrl).catch((e) => console.error("[publish error]", e.message));
    }
  };
  p.stdout.on("data", onData);
  p.stderr.on("data", onData);
  p.on("exit", (code) => { console.error(`[tunnel] exited ${code}; restarting`); tunnel = null; });
  tunnel = p;
}

startTunnel();
setInterval(() => {
  if (!tunnel) { startTunnel(); return; }
  if (tunnelUrl && publishedUrl !== tunnelUrl) {
    publish(tunnelUrl).catch((e) => console.error("[publish error]", e.message));
  }
}, INTERVAL_MS);
