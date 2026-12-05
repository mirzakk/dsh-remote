# DSH Remote

Pages launcher -> Cloudflare Worker (stable host, device-key cookie) -> cloudflared quick tunnel -> `dsh web`.

- `index.html` + `remote.json`: launcher. Checks `/__status`, then redirects to the Worker. `#k=<device key>` enrolls a device once (POSTed, never stored).
- `worker/`: gateway. Secrets (`ADMIN_KEY`, `COOKIE_SECRET`, `DEVICE_KEY_HASHES`) live in `wrangler secret`, never in git. `npm test`, `npx wrangler deploy`.
- `tools/supervisor.mjs`: keeps cloudflared + `dsh web` alive and pushes `{url, token, authority}` to the Worker. Config: `~/.dsh-remote/secrets.json`.
- Revoke: remove a hash from `DEVICE_KEY_HASHES`, or `POST /__admin/revoke`.
- `config.json` belongs to a legacy publisher and is not used by the launcher.

## Senkron mod (güncel)

Gözetmen artık ikinci bir `dsh web` açmaz. cloudflared doğrudan çalışan **masaüstü host'una** (127.0.0.1:3099) bağlanır; masaüstü penceresi ve uzaktan tarayıcı aynı süreci, aynı oturumları ve aynı çalışan ajanları görür. Tarayıcı çerezi, host'un kendi `browser-session` sırrıyla yerelde imzalanır (sır makineden çıkmaz, Worker'a yalnızca 12 saatlik imzalı çerez gider). Masaüstü uygulaması kapalıysa Worker çevrimdışı görünür.
