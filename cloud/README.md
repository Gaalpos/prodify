# Prodify Cloud

The sync server behind Prodify Plus: a Cloudflare Worker with a D1 database (users, sign-in codes, sessions, the object index) and an R2 bucket (the objects themselves).

It also serves everything the public website needs, so the app's repository can stay private:

- **The web app** at `/app/`: a copy of the app's `src/`, made by `scripts/web.mjs`.
- **Downloads** at `/download/linux`, `/download/windows` and `/download/android` (always the latest release) and `/releases/latest` (its version and files), from R2 under `releases/`.
- **The feedback board** at `/feedback`: bug reports and ideas from the website, with votes, stored in D1 (`src/public.js`).

The app encrypts everything before it uploads it, including file names. The server only ever stores scrambled bytes and can't read anyone's notes.

## Plans

| Plan | Storage | |
|---|---|---|
| Free | 100 MB | Everyone who signs in |
| Basic | 5 GB | Set by hand for now (payments come later) |
| Pro | 50 GB | Set by hand for now |

The limits are `PLANS` in `src/worker.js`. A single object can be up to 25 MB.

## Host it yourself with Docker

`selfhost/` runs this same server on any machine with Docker (database and files in one volume, sign-in codes by email or in the log). See [selfhost/README.md](selfhost/README.md).

## Run it locally

```bash
cd cloud
npm install
npm run db:local
npm run dev
```

The server runs on `http://localhost:8787`. In the app, open Settings → Account and data → Prodify Cloud → Server and enter that address.

`.dev.vars` sets `DEV=1`, so sign-in codes are shown in the app instead of being emailed.

## Put it on your Cloudflare account

1. Create a free Cloudflare account, then sign in from this folder: `npx wrangler login`.
2. Create the database: `npx wrangler d1 create prodify-cloud`. Copy the `database_id` it prints into `wrangler.toml`.
3. Create the storage bucket: `npx wrangler r2 bucket create prodify-cloud`. R2 has to be enabled once in the Cloudflare dashboard. It's free up to 10 GB.
4. Set up the tables: `npm run db:remote`.
5. Email for sign-in codes:
   1. Create a free [Resend](https://resend.com) account (3,000 emails a month) and verify a domain you own.
   2. Set `MAIL_FROM` in `wrangler.toml` to an address on that domain, for example `Prodify <login@yourdomain.com>`.
   3. Then run `npx wrangler secret put RESEND_API_KEY`.
6. Admin secret, for changing plans by hand: `npx wrangler secret put ADMIN_SECRET`. Use a long random value.
7. Deploy: `npm run deploy`. Wrangler prints the address, for example `https://prodify-cloud.<you>.workers.dev`.
8. In the app, put that address in `CLOUD_DEFAULT` in `src/app.js`, so users don't have to enter it. If you use your own domain instead of `workers.dev`, also add it to `connect-src` in `src-tauri/tauri.conf.json`.

## Publish the web app

```bash
npm run deploy:web
```

This copies the app's current `src/` into `web/app/` and deploys. A plain `npm run deploy` keeps the web app that's already in `web/app/`, so a server fix doesn't also publish unfinished app changes.

## Publish a release

After building, upload the files. Give full paths (as below): the script signs the .deb and .exe from the repo root, so relative paths break. The website's Download buttons switch to them as soon as it finishes:

```bash
npm run release -- 1.18.3 \
  "$PWD"/../src-tauri/target/release/bundle/deb/Prodify_1.18.3_amd64.deb \
  "$PWD"/../src-tauri/target/x86_64-pc-windows-msvc/release/bundle/nsis/Prodify_1.18.3_x64-setup.exe \
  "$PWD"/../src-tauri/gen/android/app/build/outputs/apk/universal/release/Prodify_1.18.3_arm64.apk
```

Then refresh the self-hosted Docker image, `ghcr.io/gaalpos/prodify-cloud` (tagged with the version and `latest`), so people running their own server get the same version:

```bash
gh workflow run selfhost-image.yml --ref plus-dev
```

Pushing a `v*` tag does the same.

## Feedback

Reports and ideas sent from the website's feedback page show up on its public board right away. Emails people leave are never shown.

- **Email alerts**: `npx wrangler secret put FEEDBACK_TO` with the address that should get one email per report (sent through Resend, like sign-in codes). Reply to the email to answer the sender, if they left an address.
- **Read everything**, emails included: `ADMIN_SECRET=… npm run feedback`
- **Change a status**: `ADMIN_SECRET=… npm run feedback -- 12 planned` (open, planned, done, or hidden to take it off the board)

Each person can send 5 an hour, and votes count once per person (by a hash of their IP address, never the address itself).

## Update an existing server

New features sometimes need new database tables. On a server set up before the feedback board, update the database once, then deploy:

```bash
npm run db:migrate:remote
npm run deploy:web
```

(Servers from before passwords and two-step verification first need `migrations/0002_password_2fa.sql`: `npx wrangler d1 execute prodify-cloud --remote --file migrations/0002_password_2fa.sql`.)

Locally, run `npm run db:migrate:local` before `npm run dev`.

## How signing in works

- **Password.** The cloud password is the account password, the same one that locks the data key. The app stretches it (PBKDF2, salted with the email, separate from the data key's) and sends only that verifier. The server keeps a salted hash of the verifier. Ten wrong passwords in a row pause password sign-in for 15 minutes.
- **Email code.** For new accounts and forgotten passwords. A device that signed in with a code in the last 15 minutes can set a new password without the old one.
- **Two-step verification.** Optional. With it on, the password or email code is followed by a 6-digit code from an authenticator app (TOTP), or one of 8 single-use backup codes. A code is never accepted twice.

## Change someone's plan

```bash
curl -X POST https://prodify-cloud.<you>.workers.dev/admin/plan \
  -H "x-admin-secret: <your admin secret>" -H "content-type: application/json" \
  -d '{"email":"someone@example.com","plan":"basic"}'
```

## How sync works

- **Objects.** Each user's data is a set of objects:
  - `account`: the account file. It holds the data key, locked with the password and the recovery key, and nothing secret.
  - `r/<hash>`: one note, task list and so on. The hash comes from the file name and the data key. The content is the encrypted name and text.
  - `a/<name>`: one photo or PDF, encrypted.
- **Revisions.** Every change bumps the object's revision and the user's sequence number.
- **Pulling.** Devices ask for `GET /changes?since=<seq>`, then download what changed. They merge it line by line, starting from the last synced version.
- **Pushing.** Devices upload with `If-Match: <revision they last saw>`. If another device changed the object in between, the server answers 409. The device then pulls, merges and tries again, so nothing is overwritten.
- **Deletes.** A delete leaves a marker, so other devices delete the object too.
