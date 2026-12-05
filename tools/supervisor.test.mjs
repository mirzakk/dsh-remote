import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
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

test("supervisor: pushes tunnel+full token, retries a down Worker, re-pushes after tunnel death, trusts the tunnel host", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sup-"));
  const puts = [];
  let reject = 1; // first PUT fails -> must be retried
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => {
      if (req.headers.authorization !== "Bearer ADM") { res.writeHead(401); return res.end(); }
      if (reject-- > 0) { res.writeHead(500); return res.end(); }
      puts.push(JSON.parse(b)); res.writeHead(200); res.end("{}");
    });
  }).listen(0);
  const port = srv.address().port;
  const counter = join(dir, "cnt"), args = join(dir, "args");
  writeFileSync(args, "");
  const sup = spawn(process.execPath, [join(here, "supervisor.mjs")], {
    env: {
      ...process.env, DSH_WORKER_URL: `http://127.0.0.1:${port}`, DSH_ADMIN_KEY: "ADM", HEARTBEAT_MS: "400", CHECK_MS: "200",
      CLOUDFLARED_CMD: JSON.stringify([process.execPath, join(here, "fake-cloudflared.mjs")]),
      DSH_CMD: JSON.stringify([process.execPath, join(here, "fake-dsh.mjs")]),
      FAKE_COUNTER: counter, FAKE_ARGS: args, USERPROFILE: dir, HOME: dir,
    },
    stdio: "ignore",
  });
  try {
    const first = await until(() => puts[0]);
    assert.equal(first.url, "https://fake-tunnel-1.trycloudflare.com");
    assert.match(first.token, /^T[a-z0-9]+END$/, "token must be complete (partial chunk must not be pushed)");
    assert.match(readFileSync(args, "utf8"), /--trusted-host fake-tunnel-1\.trycloudflare\.com/);
    assert.match(readFileSync(args, "utf8"), /--profile web --no-open --port 3098/);
    const n = puts.length;
    await until(() => puts.length > n + 1); // heartbeat keeps pushing
    // kill the fake tunnel -> new URL, new dsh with the new host, new push
    const pids = execFileSync("powershell", ["-NoProfile", "-Command", "Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" | ?{$_.CommandLine -match 'fake-cloudflared'} | %{$_.ProcessId}"]).toString().trim().split(/\s+/).filter(Boolean);
    assert.ok(pids.length > 0, "fake cloudflared running");
    for (const pid of pids) execFileSync("taskkill", ["/pid", pid, "/f"], { stdio: "ignore" });

    const second = await until(() => puts.find((p) => p.url === "https://fake-tunnel-2.trycloudflare.com"));
    assert.match(readFileSync(args, "utf8"), /--trusted-host fake-tunnel-2\.trycloudflare\.com/);
    assert.notEqual(second.token, puts[0].token, "new dsh process -> new token pushed");
  } finally {
    sup.kill();
    try { execFileSync("taskkill", ["/pid", String(sup.pid), "/t", "/f"], { stdio: "ignore" }); } catch {}
    srv.close();
  }
});
