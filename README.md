# DSH Remote

Pages launcher -> Cloudflare Worker (stable host, device-key cookie) -> cloudflared quick tunnel -> `dsh web`.

- `index.html` + `remote.json`: launcher. Checks `/__status`, then redirects to the Worker. `#k=<device key>` enrolls a device once (POSTed, never stored).
- `worker/`: gateway. Secrets (`ADMIN_KEY`, `COOKIE_SECRET`, `DEVICE_KEY_HASHES`) live in `wrangler secret`, never in git. `npm test`, `npx wrangler deploy`.
- `tools/supervisor.mjs`: keeps cloudflared + `dsh web` alive and pushes `{url, token, authority}` to the Worker. Config: `~/.dsh-remote/secrets.json`.
- Revoke: remove a hash from `DEVICE_KEY_HASHES`, or `POST /__admin/revoke`.
- `config.json` belongs to a legacy publisher and is not used by the launcher.
