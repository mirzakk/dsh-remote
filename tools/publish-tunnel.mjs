// Starts a temporary cloudflared tunnel to the local DSH web port and publishes its
// URL into the encrypted config.json of this repo (GitHub Pages). Re-publishes when
// the tunnel restarts. Needs: gh (logged in), cloudflared, env DSH_REMOTE_PASSWORD.
// Keeps the other encrypted fields (services) and refuses to run if the password
// cannot decrypt the current config.json.
import { spawn, execFile } from "node:child_process";
import { readFile, writeFile, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decryptCfg, encryptObj } from "./crypto.mjs";

const REPO = process.env.DSH_REMOTE_REPO || "mirzakk/dsh-remote";
const PORT = process.env.DSH_LOCAL_PORT || "3099";
const PASSWORD = process.env.DSH_REMOTE_PASSWORD || "";
const INTERVAL_MS = Number(process.env.DSH_PUBLISH_INTERVAL_SEC || 60) * 1000;
const ITER = 310000;
const URL_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/;

if (!PASSWORD) { console.error("DSH_REMOTE_PASSWORD is not set"); process.exit(1); }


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

let publishedUrl = null;
async function publish(url) {
  const { sha, cfg } = await getRemote();
  const current = await decryptCfg(cfg, PASSWORD); // throws if the password is wrong
  if (current.url === url) { publishedUrl = url; return; }
  const next = { ...current, url };
  const enc = await encryptObj(next, PASSWORD);
  await putRemote(enc, sha, `update tunnel config (auto) ${new Date().toISOString()}`);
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
