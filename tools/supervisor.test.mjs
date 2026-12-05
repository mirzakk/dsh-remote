import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { createHmac } from "node:crypto";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, ms = 15000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { const v = fn(); if (v) return v; await wait(100); }
  throw new Error("timeout");
}
const freePort = () => new Promise((r) => { const s = net.createServer().listen(0, () => { const p = s.address().port; s.close(() => r(p)); }); });
const SECRET = Buffer.alloc(32, 7).toString("base64url");

test("supervisor: signs a host cookie, publishes only while the desktop host is up, re-publishes after tunnel death", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sup-"));
  mkdirSync(join(dir, ".dsh"));
  writeFileSync(join(dir, ".dsh", ".credentials.yaml"), `version: 1\nrecords:\n  client-connection/browser-session:\n    kind: grant\n    payload:\n      version: 1\n      secret: ${SECRET}\n`);
  const puts = [];
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => {
      if (req.headers.authorization !== "Bearer ADM") { res.writeHead(401); return res.end(); }
      puts.push(JSON.parse(b)); res.writeHead(200); res.end("{}");
    });
  }).listen(0);
  const hostPort = await freePort();
  const sup = spawn(process.execPath, [join(here, "supervisor.mjs")], {
    env: {
      ...process.env, DSH_WORKER_URL: `http://127.0.0.1:${srv.address().port}`, DSH_ADMIN_KEY: "ADM", HEARTBEAT_MS: "300", CHECK_MS: "200",
      DSH_DESKTOP_PORT: String(hostPort),
      CLOUDFLARED_CMD: JSON.stringify([process.execPath, join(here, "fake-cloudflared.mjs")]),
      FAKE_COUNTER: join(dir, "cnt"), USERPROFILE: dir, HOME: dir,
    },
    stdio: "ignore",
  });
  let host;
  try {
    await wait(1500);
    assert.equal(puts.length, 0, "desktop host down -> nothing published (Worker goes offline)");
    host = net.createServer((s) => s.end()).listen(hostPort, "127.0.0.1");
    const first = await until(() => puts[0]);
    assert.equal(first.url, "https://fake-tunnel-1.trycloudflare.com");
    assert.equal(first.authority, `127.0.0.1:${hostPort}`);
    assert.ok(!("token" in first), "no launch token: desktop host is shared, not a second dsh web");
    const [name, value] = first.cookie.split("=");
    assert.match(name, /^dsh-auth-[A-Za-z0-9_-]+$/);
    const [v, body, sig] = value.split(".");
    assert.equal(v, "v1");
    assert.equal(sig, createHmac("sha256", Buffer.from(SECRET, "base64url")).update(body).digest("base64url"), "signature must verify with the host's secret");
    const p = JSON.parse(Buffer.from(body, "base64url"));
    assert.deepEqual([p.version, p.authority], [1, `127.0.0.1:${hostPort}`]);
    assert.ok(p.expiresAt > Date.now() && p.expiresAt > p.issuedAt);
    const n = puts.length;
    await until(() => puts.length > n + 1); // heartbeat keeps pushing a fresh cookie

    const pids = execFileSync("powershell", ["-NoProfile", "-Command", "Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" | ?{$_.CommandLine -match 'fake-cloudflared'} | %{$_.ProcessId}"]).toString().trim().split(/\s+/).filter(Boolean);
    assert.ok(pids.length > 0, "fake cloudflared running");
    for (const pid of pids) execFileSync("taskkill", ["/pid", pid, "/f"], { stdio: "ignore" });
    await until(() => puts.find((x) => x.url === "https://fake-tunnel-2.trycloudflare.com"));
  } finally {
    sup.kill();
    try { execFileSync("taskkill", ["/pid", String(sup.pid), "/t", "/f"], { stdio: "ignore" }); } catch {}
    srv.close(); host?.close();
  }
});
