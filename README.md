# DSH Remote

Pages launcher -> Cloudflare Worker (stable host, device-key cookie) -> cloudflared quick tunnel -> `dsh web`.

- `index.html` + `remote.json`: launcher. Checks `/__status`, then redirects to the Worker. `#k=<device key>` enrolls a device once (POSTed, never stored).
- `worker/`: gateway. Secrets (`ADMIN_KEY`, `COOKIE_SECRET`, `DEVICE_KEY_HASHES`) live in `wrangler secret`, never in git. `npm test`, `npx wrangler deploy`.
- `tools/supervisor.mjs`: keeps cloudflared + `dsh web` alive and pushes `{url, token, authority}` to the Worker. Config: `~/.dsh-remote/secrets.json`.
- Revoke: remove a hash from `DEVICE_KEY_HASHES`, or `POST /__admin/revoke`.
- `config.json` belongs to a legacy publisher and is not used by the launcher.

## Tünelsiz doğrudan bağlantı (güncel)

Tünel (cloudflared) yok, bilgisayarda açık port yok. `agent/agent.mjs` bilgisayardan Cloudflare Worker'a **dışarı doğru** bir WebSocket açar; Worker'daki `Relay` Durable Object tarayıcı isteklerini (HTTP, SSE, WebSocket) bu hat üzerinden çalışan **masaüstü host'una** (127.0.0.1:3099) iletir. Masaüstü penceresi ve uzaktan tarayıcı aynı süreci, aynı oturumları ve ajanları görür. Host çerezi yerelde, host'un kendi `browser-session` sırrıyla imzalanır; sır makineden çıkmaz. Ajan yalnızca masaüstü host'u ayaktayken bağlı kalır, uygulama kapalıysa Worker "çevrimdışı" gösterir; açılınca otomatik bağlanır.

- Ajan: `~/.dsh-remote/secrets.json` (`workerUrl`, `adminKey`) okur; zamanlanmış görev "DSH Remote Supervisor" oturum açılışında gizli çalıştırır. Log: `~/.dsh-remote/agent.log`.
- Test: `cd worker && npm test` (kapı), `cd agent && npm install && node --test agent.test.mjs` (wrangler dev + sahte host ile uçtan uca).
