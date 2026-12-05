// test double: prints a fresh trycloudflare URL and stays alive
import { readFileSync, writeFileSync } from "node:fs";
const f = process.env.FAKE_COUNTER;
let n = 0; try { n = Number(readFileSync(f, "utf8")); } catch {}
writeFileSync(f, String(n + 1));
console.error(`INF |  https://fake-tunnel-${n + 1}.trycloudflare.com  |`);
setInterval(() => {}, 1e6);
