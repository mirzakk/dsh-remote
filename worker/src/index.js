// DSH remote gate + reverse relay (Cloudflare Worker + Durable Object).
// Browser -> this Worker (stable host, device-key cookie) -> Relay DO <== outbound WebSocket from the PC agent ==> DSH desktop host.
// No tunnel and no inbound port: the PC dials out. DSH's own auth stays on (the agent signs the host cookie locally).
//
// Bindings: KV `STATE` (rate limit, revocation), DO `RELAY`; secrets ADMIN_KEY, COOKIE_SECRET, DEVICE_KEY_HASHES (JSON array of sha256 hex).
// Var: PAGES_ORIGIN (CORS for /__status).

const COOKIE = "dsh_dev";
const COOKIE_DAYS = 90;
const LOGIN_FAILS_PER_MIN = 10;
const enc = new TextEncoder();

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
async function hmac(secret, data) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, enc.encode(data)));
}
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
const html = (status, body, extra = {}) =>
  new Response(`<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>DSH Remote</title><body style="font:16px system-ui;background:#111;color:#eee;display:grid;place-items:center;min-height:100vh;margin:0"><main style="max-width:26rem;padding:1.5rem">${body}</main>`, {
    status,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff", ...extra },
  });
const keyForm = (msg = "") =>
  `<h2>DSH Remote</h2><p>${msg || "Bu cihaz tanıtılmamış."}</p><form method=post action=/__login><input name=k type=password placeholder="Cihaz anahtarı" autocomplete=off required style="width:100%;padding:.6rem;margin:.5rem 0"><button style="padding:.6rem 1rem">Giriş</button></form>`;

function parseCookies(h) {
  const out = {};
  for (const part of (h || "").split(/;\s*/)) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i)] = part.slice(i + 1);
  }
  return out;
}

export function createHandler({ fetchImpl = (...a) => fetch(...a), now = () => Date.now() } = {}) {
  const hashesOf = (env) => {
    try { return JSON.parse(env.DEVICE_KEY_HASHES || "[]"); } catch { return []; }
  };
  const cors = (env) => ({ "access-control-allow-origin": env.PAGES_ORIGIN || "", vary: "origin" });

  async function mintCookie(env, keyHash) {
    const iat = Math.floor(now() / 1000);
    const body = `${keyHash.slice(0, 16)}.${iat}`;
    return `${body}.${await hmac(env.COOKIE_SECRET, body)}`;
  }
  async function cookieValid(env, req) {
    const v = parseCookies(req.headers.get("cookie"))[COOKIE];
    if (!v) return false;
    const [kp, iatS, sig] = v.split(".");
    if (!kp || !iatS || !sig || !safeEq(sig, await hmac(env.COOKIE_SECRET, `${kp}.${iatS}`))) return false;
    const iat = Number(iatS);
    if (!Number.isFinite(iat) || now() / 1000 - iat > COOKIE_DAYS * 86400) return false;
    if (!hashesOf(env).some((h) => h.startsWith(kp))) return false; // key removed = revoked
    const revokedBefore = Number((await env.STATE.get("revokedBefore")) || 0);
    return iat >= revokedBefore;
  }

  async function login(req, env) {
    const ip = req.headers.get("cf-connecting-ip") || "?";
    const slot = `rl:${ip}:${Math.floor(now() / 60000)}`;
    const fails = Number((await env.STATE.get(slot)) || 0);
    if (fails >= LOGIN_FAILS_PER_MIN) return html(429, keyForm("Çok fazla deneme. Bir dakika bekleyin."), { "retry-after": "60" });
    let k = "";
    if (req.method === "POST") k = String((await req.formData()).get("k") || "");
    else k = new URL(req.url).searchParams.get("k") || "";
    const h = k ? await sha256(k) : "";
    const match = h && hashesOf(env).find((x) => safeEq(x, h));
    if (!match) {
      await env.STATE.put(slot, String(fails + 1), { expirationTtl: 120 });
      return html(401, keyForm("Anahtar geçersiz."));
    }
    const value = await mintCookie(env, match);
    return new Response(null, {
      status: 303,
      headers: {
        location: "/",
        "cache-control": "no-store",
        "set-cookie": `${COOKIE}=${value}; Path=/; Max-Age=${COOKIE_DAYS * 86400}; HttpOnly; Secure; SameSite=Lax`,
      },
    });
  }

  async function admin(req, env, path) {
    const auth = req.headers.get("authorization") || "";
    if (!env.ADMIN_KEY || !safeEq(auth, `Bearer ${env.ADMIN_KEY}`)) return new Response("unauthorized", { status: 401 });
    if (path === "/__admin/revoke" && req.method === "POST") {
      await env.STATE.put("revokedBefore", String(Math.floor(now() / 1000) + 1));
      return Response.json({ ok: true });
    }
    return new Response("not found", { status: 404 });
  }

  const relay = (env) => env.RELAY.get(env.RELAY.idFromName("agent"));

  return async function handle(req, env) {
    const u = new URL(req.url);
    const p = u.pathname;
    if (p === "/__status") {
      if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: { ...cors(env), "access-control-allow-methods": "GET" } });
      const r = await relay(env).fetch("https://relay/__relay_status").then((x) => x.json()).catch(() => ({ online: false }));
      return Response.json({ online: !!r.online }, { headers: { ...cors(env), "cache-control": "no-store" } });
    }
    if (p === "/__agent") return relay(env).fetch(req); // the PC dials in; it authenticates with ADMIN_KEY inside the socket
    if (p === "/__login") return login(req, env);
    if (p === "/__logout") {
      return new Response(null, { status: 303, headers: { location: "/", "set-cookie": `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax` } });
    }
    if (p.startsWith("/__admin/")) return admin(req, env, p);
    if (!(await cookieValid(env, req))) return html(401, keyForm());
    return relay(env).fetch(req);
  };
}

const handle = createHandler();
export default { fetch: (req, env) => handle(req, env) };

// ---- Relay Durable Object: one instance ("agent") holds the PC's outbound WebSocket and multiplexes HTTP + WebSocket over it ----
const b64 = (u8) => { let s = ""; for (let i = 0; i < u8.length; i += 8192) s += String.fromCharCode(...u8.subarray(i, i + 8192)); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const STALE_MS = 75_000;
const offline = (why = "Bilgisayar henüz bağlanmadı.") => html(503, `<h2>DSH çevrimdışı</h2><p>${why}</p><script>setTimeout(()=>location.reload(),5000)</script>`);
const fwdHeaders = (h) => [...h].filter(([k]) => !/^(cf-|x-forwarded|x-real-ip|cookie$|host$|connection$|upgrade$|sec-websocket-(key|version|extensions))/i.test(k));
const closeCode = (c) => (c === 1000 || (c >= 3000 && c <= 4999) ? c : 1000);

export class Relay {
  constructor(state, env) {
    this.env = env;
    this.agent = null;
    this.seen = 0;
    this.n = 0;
    this.http = new Map();
    this.ws = new Map();
  }
  get online() { return !!this.agent && Date.now() - this.seen < STALE_MS; }
  send(m) { this.agent.send(JSON.stringify(m)); }

  async fetch(req) {
    const u = new URL(req.url);
    if (u.pathname === "/__relay_status") return Response.json({ online: this.online });
    if (u.pathname === "/__agent") return this.acceptAgent(req);
    if (!this.online) return offline();
    if (req.headers.get("upgrade") === "websocket") return this.openWs(req, u);
    return this.proxyHttp(req, u);
  }

  acceptAgent(req) {
    if (req.headers.get("upgrade") !== "websocket") return new Response("expected websocket", { status: 426 });
    const [client, server] = Object.values(new WebSocketPair());
    server.accept();
    let authed = false;
    const timer = setTimeout(() => { if (!authed) server.close(1008, "auth"); }, 5000);
    server.addEventListener("message", (e) => {
      let m;
      try { m = JSON.parse(e.data); } catch { return; }
      if (!authed) {
        if (m.t === "auth" && this.env.ADMIN_KEY && safeEq(String(m.key), this.env.ADMIN_KEY)) {
          authed = true;
          clearTimeout(timer);
          if (this.agent && this.agent !== server) { try { this.agent.close(1000, "replaced"); } catch {} this.failAll(); }
          this.agent = server;
          this.seen = Date.now();
          server.send(JSON.stringify({ t: "ok" }));
        } else server.close(1008, "auth");
        return;
      }
      this.seen = Date.now();
      this.fromAgent(m);
    });
    server.addEventListener("close", () => { clearTimeout(timer); if (this.agent === server) { this.agent = null; this.failAll(); } });
    return new Response(null, { status: 101, webSocket: client });
  }

  failAll() {
    for (const e of this.http.values()) { e.rej(new Error("agent gone")); e.w.abort().catch(() => {}); }
    this.http.clear();
    for (const e of this.ws.values()) { e.rej(new Error("agent gone")); try { e.server.close(1011, "agent gone"); } catch {} }
    this.ws.clear();
  }

  fromAgent(m) {
    if (m.t === "hb") return this.send({ t: "hb" });
    const h = this.http.get(m.id);
    const w = this.ws.get(m.id);
    if (m.t === "res" && h) h.res({ status: m.status, headers: m.headers });
    else if (m.t === "chunk" && h) h.w.write(unb64(m.b)).catch(() => {});
    else if (m.t === "end" && h) { this.http.delete(m.id); h.w.close().catch(() => {}); }
    else if (m.t === "err" && h) { this.http.delete(m.id); h.rej(new Error(m.msg || "upstream")); h.w.abort().catch(() => {}); }
    else if (m.t === "wsopened" && w) w.open(m.protocol || "");
    else if (m.t === "wsfail" && w) w.rej(new Error("ws"));
    else if (m.t === "wsmsg" && w) { try { w.server.send(m.bin ? unb64(m.d).buffer : m.d); } catch {} }
    else if (m.t === "wsclose" && w) { this.ws.delete(m.id); try { w.server.close(closeCode(m.code), String(m.reason || "").slice(0, 100)); } catch {} }
  }

  async proxyHttp(req, u) {
    const id = ++this.n;
    let body = null;
    if (!["GET", "HEAD"].includes(req.method)) {
      const buf = new Uint8Array(await req.arrayBuffer());
      if (buf.length > 8 * 1024 * 1024) return new Response("payload too large", { status: 413 });
      body = b64(buf);
    }
    const ts = new TransformStream();
    const e = { w: ts.writable.getWriter() };
    const head = new Promise((res, rej) => { e.res = res; e.rej = rej; });
    head.catch(() => {});
    this.http.set(id, e);
    this.send({ t: "req", id, method: req.method, path: u.pathname + u.search, headers: fwdHeaders(req.headers), body });
    req.signal?.addEventListener("abort", () => { if (this.http.delete(id)) { try { this.send({ t: "abort", id }); } catch {} e.w.abort().catch(() => {}); } });
    const timer = setTimeout(() => e.rej(new Error("timeout")), 60_000);
    try {
      const h = await head;
      clearTimeout(timer);
      const nullBody = req.method === "HEAD" || [101, 204, 205, 304].includes(h.status);
      if (nullBody) { this.http.delete(id); e.w.close().catch(() => {}); }
      return new Response(nullBody ? null : ts.readable, { status: h.status, headers: h.headers });
    } catch {
      clearTimeout(timer);
      this.http.delete(id);
      return offline("Bilgisayar yanıt vermedi, yeniden deneniyor.");
    }
  }

  async openWs(req, u) {
    const id = ++this.n;
    const [client, server] = Object.values(new WebSocketPair());
    server.accept();
    server.binaryType = "arraybuffer"; // Workers default is "blob"
    const e = { server };
    const opened = new Promise((res, rej) => { e.open = res; e.rej = rej; });
    opened.catch(() => {});
    this.ws.set(id, e);
    server.addEventListener("message", (ev) => {
      if (!this.agent) return;
      const bin = typeof ev.data !== "string";
      this.send({ t: "wsmsg", id, bin, d: bin ? b64(new Uint8Array(ev.data)) : ev.data });
    });
    server.addEventListener("close", (ev) => { if (this.ws.delete(id) && this.agent) this.send({ t: "wsclose", id, code: ev.code, reason: ev.reason }); });
    const protocols = (req.headers.get("sec-websocket-protocol") || "").split(",").map((x) => x.trim()).filter(Boolean);
    this.send({ t: "wsopen", id, path: u.pathname + u.search, headers: fwdHeaders(req.headers), protocols });
    const timer = setTimeout(() => e.rej(new Error("timeout")), 15_000);
    try {
      const protocol = await opened;
      clearTimeout(timer);
      return new Response(null, { status: 101, webSocket: client, headers: protocol ? { "sec-websocket-protocol": protocol } : {} });
    } catch {
      clearTimeout(timer);
      this.ws.delete(id);
      try { server.close(1011, "upstream"); } catch {}
      return new Response("bad gateway", { status: 502 });
    }
  }
}
