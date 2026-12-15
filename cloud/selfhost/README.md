# Prodify Cloud on your own server (Docker)

Run your own Prodify Cloud: sync for you, your family or your team, on a machine you control. It's the same server as
the hosted Prodify Cloud, run by Cloudflare's local runtime instead of Cloudflare. Everything is kept in one Docker
volume: a SQLite database (accounts, the index of what's stored) and the stored files.

The app encrypts everything on the device before uploading it, so even on your own server the data is unreadable without
your account password.

## Start it

You need Docker with Compose (Docker Desktop, or `docker` and the compose plugin on Linux). The image is published at
`ghcr.io/gaalpos/prodify-cloud` for amd64 and arm64 (a Raspberry Pi 4 or 5 works). The step-by-step guide is on the
website: https://prodify.gaalpos.dev/docs/selfhost/

```bash
mkdir prodify-cloud && cd prodify-cloud
curl -O https://prodify.gaalpos.dev/selfhost/docker-compose.yml
curl -o .env https://prodify.gaalpos.dev/selfhost/env.example   # then fill it in (see below)
docker compose up -d
```

Then the server answers on port 8787:

- `http://<your server>:8787/app/`: the web app, already set up to sync with this server (it needs HTTPS to sign in, see below)
- `http://<your server>:8787/admin/`: the admin page (with `ADMIN_SECRET`)

Logs: `docker compose logs -f prodify-cloud`. Updates: `docker compose pull && docker compose up -d`. The database
tables are set up and updated on every start, and your data stays in the `prodify-data` volume.

**Building it yourself** from this repository instead: `cd cloud/selfhost && cp .env.example .env && docker compose up -d --build`.

## Settings (`.env`)

| Setting | |
|---|---|
| `ADMIN_SECRET` | A long random secret for the admin page: accounts, plans, pausing sign-ups. `openssl rand -hex 32` makes one. Without it, the admin page is off. |
| `RESEND_API_KEY`, `MAIL_FROM` | Sign-in codes by email, through [Resend](https://resend.com) (free up to 3,000 emails a month; verify your domain there). Leave the key empty and codes are printed in the server log instead: look for `[sign-in code]` in `docker compose logs`. That's fine for a personal or family server. |
| `SIGNUPS` | `closed` stops new accounts (the ones already there keep working). Create your accounts first, then close it. |
| `STORAGE_LIMIT` | Storage for each account. Empty for no limit (the default), or a size such as `500MB`, `50GB` or `2TB`. The hosted plans don't apply here. |
| `PORT` | The port on this machine. Default 8787. |

## Connect the apps

The address goes in the sign-in form, under **Server**. On a local account, open **Settings → Account and data** and
choose **Move…** next to *Move to Prodify Cloud*; if the device is signed in to the hosted Prodify Cloud, **Sign out**
there first. Then open **Server**, enter your server's HTTPS address (for example `https://prodify.example.com` or
`https://minipc.tail1234.ts.net`), press **Save**, then **Email me a code** (the first time, choose a password and **Create account**; on other devices, sign in with it). Each device has to be pointed at the
server once. The guide on the website has the full steps: https://prodify.gaalpos.dev/docs/selfhost/

Accounts on your server are separate from the hosted Prodify Cloud.

## Reaching it from outside your home

- **Tailscale** is the simplest: `tailscale serve --bg 8787` on the server, then use its `https://<machine>.<tailnet>.ts.net` address.
- **On the internet**, put it behind HTTPS with a reverse proxy (Caddy, Nginx Proxy Manager, Traefik, Cloudflare
  Tunnel…). With Caddy: `prodify.example.com { reverse_proxy localhost:8787 }`.

**Use HTTPS.** Browsers only allow the encryption Prodify uses on HTTPS pages (or on `localhost`), so
`http://<server>:8787/app/` opens but can't sign in, and Android blocks plain `http://` connections by default. With
Tailscale, `tailscale serve --bg 8787` on the server gives you `https://<machine>.<tailnet>.ts.net`, with a
certificate, for the web app and every app.

## Back it up

Everything is in the `prodify-data` volume. Stop the server for a moment so the database is copied in one piece:

```bash
docker compose stop
docker run --rm -v prodify-cloud_prodify-data:/data -v "$PWD":/backup alpine tar czf /backup/prodify-data.tgz -C /data .
docker compose start
```

(The volume's full name is `<folder>_prodify-data`; `docker volume ls` shows it.) To restore, replacing what's there:

```bash
docker compose stop
docker run --rm -v prodify-cloud_prodify-data:/data -v "$PWD":/backup alpine sh -c "rm -rf /data/* && tar xzf /backup/prodify-data.tgz -C /data"
docker compose start
```

## Safety

Only the server itself is reachable from outside. The runtime's local debugging routes (`/cdn-cgi/…`, which can read
the database) stay inside the container: a small gate in front (`gate.mjs`) forwards everything else and refuses those.
