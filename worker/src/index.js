// DSH remote gate + reverse proxy (Cloudflare Worker).
// Browser -> this Worker (stable host, device-key cookie) -> quick tunnel -> `dsh web`.
// The DSH launch token and DSH session cookie live only in KV; DSH's own auth stays on.
//
// Bindings: KV `STATE`; secrets ADMIN_KEY, COOKIE_SECRET, DEVICE_KEY_HASHES (JSON array of sha256 hex).
// Var: PAGES_ORIGIN (CORS for /__status).

const COOKIE = "dsh_dev";
const COOKIE_DAYS = 90;
const ONLINE_MS = 120_000;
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
    if (path === "/__admin/tunnel" && req.method === "PUT") {
      const b = await req.json().catch(() => null);
      if (!b || !/^https:\/\/[a-z0-9-]+\.trycloudflare\.com\/?$/.test(b.url || "") || !(b.token || b.cookie)) return new Response("bad body", { status: 400 });
      if (b.authority !== undefined && !/^127\.0\.0\.1:\d{2,5}$/.test(b.authority)) return new Response("bad authority", { status: 400 });
      if (b.cookie !== undefined && !/^dsh-auth-[A-Za-z0-9_-]+=v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(b.cookie)) return new Response("bad cookie", { status: 400 });
      const url = b.url.replace(/\/$/, "");
      const prev = JSON.parse((await env.STATE.get("tunnel")) || "null");
      const changed = !prev || prev.url !== url || prev.token !== b.token;
      await env.STATE.put("tunnel", JSON.stringify({ url, token: b.token, authority: b.authority, updated: now() }));
      // cookie mode: the supervisor signs the host's own browser cookie (no launch token); token mode: log in lazily
      if (b.cookie) await env.STATE.put("dshCookie", JSON.stringify({ value: b.cookie, for: url }));
      else if (changed) await env.STATE.delete("dshCookie"); // new upstream -> log in again on next request
      return Response.json({ ok: true, changed });
    }
    if (path === "/__admin/revoke" && req.method === "POST") {
      await env.STATE.put("revokedBefore", String(Math.floor(now() / 1000) + 1));
      return Response.json({ ok: true });
    }
    return new Response("not found", { status: 404 });
  }

  async function upstreamLogin(env, tun) {
    if (!tun.token) return null; // cookie mode: only the supervisor can mint a new one (<=30 s)
    const r = await fetchImpl(`${tun.url}/?token=${encodeURIComponent(tun.token)}`, { redirect: "manual" });
    const sc = r.headers.get("set-cookie");
    if (!sc) return null;
    const value = sc.split(";")[0];
    await env.STATE.put("dshCookie", JSON.stringify({ value, for: tun.url }));
    return value;
  }
  async function upstreamCookie(env, tun) {
    const c = JSON.parse((await env.STATE.get("dshCookie")) || "null");
    return c && c.for === tun.url ? c.value : upstreamLogin(env, tun);
  }

  async function proxy(req, env) {
    const tun = JSON.parse((await env.STATE.get("tunnel")) || "null");
    if (!tun) return html(503, "<h2>DSH çevrimdışı</h2><p>Bilgisayar henüz bağlanmadı.</p><script>setTimeout(()=>location.reload(),5000)</script>");
    const u = new URL(req.url);
    const origin = new URL(tun.url).origin;
    const upOrigin = tun.authority ? `http://${tun.authority}` : origin; // DSH only trusts loopback Origin/Host for /api
    const spare = !["GET", "HEAD"].includes(req.method) ? req.clone() : null; // body can be sent once; keep a copy for the re-login retry
    const build = (cookie, src) => {
      const h = new Headers(src.headers);
      for (const n of [...h.keys()]) if (n.startsWith("cf-") || n.startsWith("x-forwarded") || n === "x-real-ip") h.delete(n);
      h.set("cookie", cookie || "");
      if (h.has("origin")) h.set("origin", upOrigin);
      if (h.has("referer")) h.set("referer", upOrigin + "/");
      return new Request(origin + u.pathname + u.search, { method: src.method, headers: h, body: ["GET", "HEAD"].includes(src.method) ? undefined : src.body, redirect: "manual", duplex: "half" });
    };
    let cookie, r;
    try {
      cookie = await upstreamCookie(env, tun);
      r = await fetchImpl(build(cookie, req));
      if (r.status === 401 && req.headers.get("upgrade") !== "websocket") {
        cookie = await upstreamLogin(env, tun);
        r = await fetchImpl(build(cookie, spare || req));
      }
    } catch {
      return html(503, "<h2>DSH çevrimdışı</h2><p>Tünel yanıt vermiyor, yeniden deneniyor.</p><script>setTimeout(()=>location.reload(),5000)</script>");
    }
    if (r.status === 530 || r.status === 1033) return html(503, "<h2>DSH çevrimdışı</h2><p>Tünel kapalı.</p><script>setTimeout(()=>location.reload(),5000)</script>");
    if (r.status === 101) return r;
    const out = new Response(r.body, r);
    out.headers.delete("set-cookie");
    const loc = out.headers.get("location");
    for (const o of [origin, upOrigin]) if (loc && loc.startsWith(o)) out.headers.set("location", u.origin + loc.slice(o.length));
    return out;
  }

  return async function handle(req, env) {
    const u = new URL(req.url);
    const p = u.pathname;
    if (p === "/__status") {
      if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: { ...cors(env), "access-control-allow-methods": "GET" } });
      const tun = JSON.parse((await env.STATE.get("tunnel")) || "null");
      const online = !!tun && now() - tun.updated < ONLINE_MS;
      return Response.json({ online, updated: tun ? tun.updated : null }, { headers: { ...cors(env), "cache-control": "no-store" } });
    }
    if (p === "/__login") return login(req, env);
    if (p === "/__logout") {
      return new Response(null, { status: 303, headers: { location: "/", "set-cookie": `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax` } });
    }
    if (p.startsWith("/__admin/")) return admin(req, env, p);
    if (!(await cookieValid(env, req))) return html(401, keyForm());
    return proxy(req, env);
  };
}

const handle = createHandler();
export default { fetch: (req, env) => handle(req, env) };
