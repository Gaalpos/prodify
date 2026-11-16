/* The public side of Prodify Cloud, used by the website: release downloads and the feedback board.
   Downloads live in R2 under "releases/": "releases/latest.json" describes the current release and each file is
   "releases/<version>/<file name>" (scripts/release.mjs uploads them). Feedback lives in D1 (migrations/0003). */

import { PLANS } from './billing.js';
import { getConfig, setConfig, purgeUser, sendMail } from './admin.js';

const KINDS = ['bug', 'idea'], STATUS = ['open', 'planned', 'done', 'hidden'];
const PLATFORMS = { linux: /_amd64\.deb$/, windows: /_x64-setup\.exe$/, android: /_arm64\.apk$/ };
const SEND_LIMIT = 5, SEND_WINDOW = 60 * 60 * 1000; // reports per person per hour
const LIMITS = { title: 140, body: 5000, platform: 80, version: 20, section: 40, email: 254 };

// Who's asking, as a hash: enough to limit spam and count one vote per person, without keeping the address.
const sender = (req, sha) => sha('sender:' + (req.headers.get('cf-connecting-ip') || ''));
const clip = (v, n) => String(v == null ? '' : v).replace(/\s+$/, '').slice(0, n);
const shown = (r) => ({ id: r.id, kind: r.kind, title: r.title, body: r.body, platform: r.platform, version: r.version, section: r.section, status: r.status, votes: r.votes, created: r.created, updated: r.updated });

// GET /releases/latest: {version, date, files: [{name, size, platform}]}.
async function latest(env) {
  const obj = await env.BLOBS.get('releases/latest.json');
  return obj ? JSON.parse(await obj.text()) : null;
}

// GET /download/<linux|windows|android> (the current release) or /download/<version>/<file>.
async function download(env, path, method, CORS) {
  let key;
  const parts = path.split('/').filter(Boolean);
  if (parts.length === 1 && PLATFORMS[parts[0]]) {
    const rel = await latest(env), f = rel && rel.files.find((x) => PLATFORMS[parts[0]].test(x.name));
    if (!f) return new Response('No download for that platform yet', { status: 404, headers: CORS });
    key = `releases/${rel.version}/${f.name}`;
  } else if (parts.length === 2 && /^[0-9][0-9A-Za-z.-]{0,30}$/.test(parts[0]) && /^[A-Za-z0-9._-]{1,120}$/.test(parts[1])) {
    key = `releases/${parts[0]}/${parts[1]}`;
  } else return new Response('Not found', { status: 404, headers: CORS });
  const obj = method === 'HEAD' ? await env.BLOBS.head(key) : await env.BLOBS.get(key);
  if (!obj) return new Response('Not found', { status: 404, headers: CORS });
  const name = key.split('/').pop();
  return new Response(method === 'HEAD' ? null : obj.body, {
    headers: {
      'content-type': /\.apk$/.test(name) ? 'application/vnd.android.package-archive' : 'application/octet-stream',
      'content-disposition': `attachment; filename="${name}"`,
      'content-length': String(obj.size),
      'cache-control': 'public, max-age=300',
      ...CORS,
    },
  });
}

/* GET /update/<target>/<arch>/<current version>/<bundle type>: what the app's updater asks. 204 when the current
   release isn't newer or has no signed file for that install; else {version, pub_date, url, signature} (the
   minisign signature scripts/release.mjs made). Phones (/update/android/…) get {version, url} to show a download. */
const UPD = { 'linux-deb': PLATFORMS.linux, 'windows-nsis': PLATFORMS.windows, 'android-apk': PLATFORMS.android };
const semver = (v) => String(v || '').replace(/^v/, '').split('-')[0].split('.').map((x) => +x || 0);
const newer = (a, b) => { const x = semver(a), y = semver(b); for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); return false; };
async function update(env, url, path, CORS) {
  const [target, , current, bundle] = path.split('/').filter(Boolean);
  const rx = UPD[`${target}-${bundle || (target === 'windows' ? 'nsis' : target === 'linux' ? 'deb' : 'apk')}`];
  const rel = rx && (await latest(env));
  const f = rel && rel.files.find((x) => rx.test(x.name));
  const none = new Response(null, { status: 204, headers: CORS });
  if (!f || !newer(rel.version, current)) return none;
  const link = `${url.origin}/download/${rel.version}/${encodeURIComponent(f.name)}`;
  if (target === 'android') return new Response(JSON.stringify({ version: rel.version, pub_date: rel.date, url: link }), { headers: { 'content-type': 'application/json', ...CORS } });
  if (!f.sig) return none;
  return new Response(JSON.stringify({ version: rel.version, pub_date: `${rel.date}T00:00:00Z`, notes: rel.notes || '', url: link, signature: f.sig }), {
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...CORS },
  });
}

/* Sign in with Wikipedia (Storage → Wikipedia in the app). Wikipedia sends the browser back to
   GET /oauth/wikipedia?code=…&state=…; the code is kept for a few minutes under its state (in R2) and the app, which
   started the sign-in and polls GET /oauth/wikipedia/poll?state=…, takes it once. The code alone is useless: the app
   alone holds the PKCE verifier that exchanges it for a token. */
const STATE_RX = /^[A-Za-z0-9_-]{16,80}$/;
const page = (title, text) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title} · Prodify</title><style>body{font:16px/1.5 system-ui,sans-serif;background:#16181d;color:#e8e8ea;display:grid;place-items:center;min-height:100vh;margin:0;padding:24px;box-sizing:border-box}main{max-width:420px;text-align:center}h1{font-size:22px;margin:0 0 8px}p{color:#a9acb4;margin:0}</style></head><body><main><h1>${title}</h1><p>${text}</p></main></body></html>`;
async function wikiOauth(env, url, path, CORS) {
  const state = url.searchParams.get('state') || '';
  if (!STATE_RX.test(state)) return new Response('Bad request', { status: 400, headers: CORS });
  const key = `oauth/wikipedia/${state}.json`;
  if (path === 'poll') {
    const o = await env.BLOBS.get(key);
    if (!o) return new Response(null, { status: 204, headers: CORS });
    const d = JSON.parse(await o.text());
    await env.BLOBS.delete(key);
    if (Date.now() - d.at > 10 * 60 * 1000) return new Response(null, { status: 204, headers: CORS });
    return new Response(JSON.stringify(d), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...CORS } });
  }
  const code = url.searchParams.get('code') || '', error = url.searchParams.get('error') || '';
  await env.BLOBS.put(key, JSON.stringify({ code: code.slice(0, 2000), error: error.slice(0, 200), at: Date.now() }));
  const ok = !!code && !error;
  return new Response(page(ok ? 'You’re signed in' : 'Not signed in', ok ? 'Go back to Prodify: your Wikipedia lists appear in Storage → Wikipedia. You can close this tab.' : 'Wikipedia didn’t give access. Go back to Prodify to try again.'), { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });
}

async function notify(env, item) {
  if (!env.FEEDBACK_TO || !env.RESEND_API_KEY) return;
  const lines = [item.body, '', `Platform: ${item.platform || '-'}`, `Version: ${item.version || '-'}`, `Section: ${item.section || '-'}`, `Reply to: ${item.email || '(no email given)'}`, '', `#${item.id} · change its status with: npm run feedback -- ${item.id} planned|done|hidden`];
  await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      from: env.MAIL_FROM || 'Prodify <onboarding@resend.dev>',
      to: [env.FEEDBACK_TO],
      ...(item.email ? { reply_to: item.email } : {}),
      subject: `[Prodify ${item.kind === 'bug' ? 'bug' : 'idea'}] ${item.title}`,
      text: lines.join('\n'),
    }),
  }).catch(() => {});
}

// POST /feedback {kind, title, body, platform, version, section, email, website}: "website" is a field people
// can't see; bots that fill it in are thanked and ignored.
async function submit(req, env, { json, fail, sha, ctx }) {
  const b = await req.json().catch(() => ({}));
  if (b.website) return json({ ok: true });
  const kind = KINDS.includes(b.kind) ? b.kind : null;
  const title = clip(b.title, LIMITS.title).trim(), body = clip(b.body, LIMITS.body).trim();
  const email = clip(b.email, LIMITS.email).trim().toLowerCase();
  if (!kind) return fail(400, 'Choose a bug report or an idea');
  if (title.length < 4) return fail(400, 'Give it a short title');
  if (body.length < 10) return fail(400, 'Tell us a little more');
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail(400, 'That email doesn’t look right');
  const who = await sender(req, sha), now = Date.now();
  const { n } = await env.DB.prepare('SELECT COUNT(*) AS n FROM feedback WHERE sender = ? AND created > ?').bind(who, now - SEND_WINDOW).first();
  if (n >= SEND_LIMIT) return fail(429, 'That’s a lot of reports in one hour. Please try again later.');
  const item = { kind, title, body, platform: clip(b.platform, LIMITS.platform), version: clip(b.version, LIMITS.version), section: clip(b.section, LIMITS.section), email };
  const r = await env.DB.prepare('INSERT INTO feedback (kind, title, body, platform, version, section, email, sender, created, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
    .bind(item.kind, item.title, item.body, item.platform, item.version, item.section, item.email, who, now, now).run();
  item.id = r.meta.last_row_id;
  ctx.waitUntil(notify(env, item));
  return json({ ok: true, id: item.id });
}

// GET /feedback?kind=idea|bug&status=open|planned|done&sort=votes|new&limit=20: the public board (no emails).
async function list(url, env, { json }) {
  const kind = url.searchParams.get('kind'), status = (url.searchParams.get('status') || 'open,planned').split(',').filter((s) => STATUS.includes(s) && s !== 'hidden');
  const sort = url.searchParams.get('sort') === 'new' ? 'updated DESC' : 'votes DESC, created DESC';
  const limit = Math.min(50, Math.max(1, parseInt(url.searchParams.get('limit') || '20', 10) || 20));
  const where = ['status IN (' + (status.length ? status : ['open']).map(() => '?').join(',') + ')'], args = [...(status.length ? status : ['open'])];
  if (KINDS.includes(kind)) { where.push('kind = ?'); args.push(kind); }
  const { results } = await env.DB.prepare(`SELECT * FROM feedback WHERE ${where.join(' AND ')} ORDER BY ${sort} LIMIT ?`).bind(...args, limit).all();
  return json({ items: results.map(shown) }, 200, { 'cache-control': 'public, max-age=30' });
}

// POST /feedback/<id>/vote: adds this person's vote, or takes it back if they'd already voted.
async function vote(req, env, id, { json, fail, sha }) {
  const item = await env.DB.prepare('SELECT id, status FROM feedback WHERE id = ?').bind(id).first();
  if (!item || item.status === 'hidden') return fail(404, 'Not found');
  const who = await sender(req, sha);
  const had = await env.DB.prepare('SELECT 1 FROM feedback_votes WHERE item = ? AND voter = ?').bind(id, who).first();
  await env.DB.batch(had
    ? [env.DB.prepare('DELETE FROM feedback_votes WHERE item = ? AND voter = ?').bind(id, who)]
    : [env.DB.prepare('INSERT INTO feedback_votes (item, voter, created) VALUES (?, ?, ?)').bind(id, who, Date.now())]);
  const { n } = await env.DB.prepare('SELECT COUNT(*) AS n FROM feedback_votes WHERE item = ?').bind(id).first();
  await env.DB.prepare('UPDATE feedback SET votes = ? WHERE id = ?').bind(n, id).run();
  return json({ votes: n, voted: !had });
}

// GET /admin/feedback (everything, emails included) and POST /admin/feedback {id, status} or {id, delete: true},
// with x-admin-secret. The admin page (admin/index.html, served at /admin/) uses these.
async function admin(req, env, { json, fail }) {
  if (!env.ADMIN_SECRET || req.headers.get('x-admin-secret') !== env.ADMIN_SECRET) return fail(403, 'Forbidden');
  if (req.method === 'GET') {
    const { results } = await env.DB.prepare('SELECT * FROM feedback ORDER BY created DESC LIMIT 200').all();
    return json({ items: results.map((r) => ({ ...shown(r), email: r.email })) });
  }
  const { id, status, delete: del } = await req.json().catch(() => ({}));
  if (del) {
    const r = await env.DB.prepare('DELETE FROM feedback WHERE id = ?').bind(id).run();
    await env.DB.prepare('DELETE FROM feedback_votes WHERE item = ?').bind(id).run();
    return r.meta.changes ? json({ ok: true }) : fail(404, 'No such item');
  }
  if (!STATUS.includes(status)) return fail(400, 'Status must be open, planned, done or hidden');
  const r = await env.DB.prepare('UPDATE feedback SET status = ?, updated = ? WHERE id = ?').bind(status, Date.now(), id).run();
  return r.meta.changes ? json({ ok: true }) : fail(404, 'No such item');
}

// GET /admin/users: every Prodify Cloud account with its plan, storage, signed-in devices and last activity, for the
// admin page. Only facts about the account: no password hashes or authenticator secrets (just whether they're set),
// and nobody's notes, which are encrypted anyway. POST /admin/users {id, action: 'signout'} signs an account out on
// every device; {id, action: 'block' | 'unblock' | 'delete', notify, reason} blocks an account (signed out, can't sign in
// or sync), lets it back in, or deletes it with everything stored in it; with notify, the person gets an email.
// POST /admin/config {signups} opens or closes new accounts. Plans are changed with POST /admin/plan (worker.js).
const mailText = {
  delete: (u, r) => `Hi,\n\nYour Prodify Cloud account (${u.email}) has been deleted, together with everything stored in it.${r ? `\n\nReason: ${r}` : ''}\n\nThe notes on your devices aren't touched: Prodify keeps them there as a local account.\n\nIf you think this is a mistake, reply to this email.\n\nProdify`,
  block: (u, r) => `Hi,\n\nYour Prodify Cloud account (${u.email}) has been blocked: it can't sign in or sync for now.${r ? `\n\nReason: ${r}` : ''}\n\nThe notes on your devices aren't touched.\n\nIf you think this is a mistake, reply to this email.\n\nProdify`,
  unblock: (u) => `Hi,\n\nYour Prodify Cloud account (${u.email}) can sign in and sync again.\n\nProdify`,
};
const mailSubject = { delete: 'Your Prodify Cloud account was deleted', block: 'Your Prodify Cloud account is blocked', unblock: 'Your Prodify Cloud account is back' };
async function adminConfig(req, env, { json, fail }) {
  if (!env.ADMIN_SECRET || req.headers.get('x-admin-secret') !== env.ADMIN_SECRET) return fail(403, 'Forbidden');
  const cfg = await getConfig(env);
  if (req.method === 'POST') {
    const { signups } = await req.json().catch(() => ({}));
    if (typeof signups !== 'boolean') return fail(400, 'signups must be true or false');
    await setConfig(env, { ...cfg, signups });
  }
  return json({ signups: (await getConfig(env)).signups });
}
async function adminUsers(req, env, { json, fail }) {
  if (!env.ADMIN_SECRET || req.headers.get('x-admin-secret') !== env.ADMIN_SECRET) return fail(403, 'Forbidden');
  if (req.method === 'POST') {
    const { id, action, notify, reason } = await req.json().catch(() => ({}));
    if (['block', 'unblock', 'delete'].includes(action)) {
      const u = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(String(id || '')).first();
      if (!u) return fail(404, 'No such account');
      const cfg = await getConfig(env), blocked = { ...cfg.blocked }, why = String(reason || '').trim().slice(0, 500);
      if (action === 'delete') { await purgeUser(env, u); delete blocked[u.id] }
      else if (action === 'block') { blocked[u.id] = { email: u.email, at: Date.now(), reason: why }; await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(u.id).run() }
      else delete blocked[u.id];
      await setConfig(env, { ...cfg, blocked });
      const mailed = notify ? await sendMail(env, u.email, mailSubject[action], mailText[action](u, why)).catch(() => false) : false;
      return json({ ok: true, mailed });
    }
    if (action !== 'signout') return fail(400, 'Unknown action');
    const r = await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(String(id || '')).run();
    return json({ ok: true, devices: r.meta.changes });
  }
  const cfg = await getConfig(env);
  const [{ results: users }, { results: sessions }, { results: files }] = await env.DB.batch([
    env.DB.prepare('SELECT * FROM users ORDER BY created DESC LIMIT 1000'),
    env.DB.prepare('SELECT user_id, device, created, last_used FROM sessions ORDER BY last_used DESC'),
    env.DB.prepare('SELECT user_id, COUNT(*) AS n FROM objects WHERE deleted = 0 GROUP BY user_id'),
  ]);
  const dev = {}, nfiles = Object.fromEntries(files.map((f) => [f.user_id, f.n]));
  for (const x of sessions) (dev[x.user_id] ||= []).push({ device: x.device, created: x.created, lastUsed: x.last_used });
  return json({
    users: users.map((u) => {
      const plan = u.plan === 'basic' ? 'plus' : u.plan, d = dev[u.id] || [];
      return {
        id: u.id, email: u.email, plan, used: u.used, quota: PLANS[u.plan] || PLANS.free, created: u.created,
        lastSeen: d.length ? d[0].lastUsed : 0, devices: d, files: nfiles[u.id] || 0,
        password: !!u.pw_hash, twoStep: !!u.totp, locked: (u.lock_until || 0) > Date.now(),
        planUntil: u.plan_until || 0, themes: !!u.themes, blocked: !!cfg.blocked[u.id],
      };
    }),
    plans: Object.keys(PLANS).filter((k) => k !== 'basic'),
    signups: cfg.signups,
  });
}

// Handles the public routes; returns null for anything else so the sync API takes over.
export async function publicRoute(req, env, ctx, url, h) {
  const p = url.pathname, m = req.method;
  if (p === '/releases/latest' && m === 'GET') {
    const rel = await latest(env);
    return rel ? h.json(rel, 200, { 'cache-control': 'public, max-age=300' }) : h.fail(404, 'No release yet');
  }
  if (p.startsWith('/download/') && (m === 'GET' || m === 'HEAD')) return download(env, p.slice(10), m, h.CORS);
  if (p.startsWith('/update/') && m === 'GET') return update(env, url, p.slice(8), h.CORS);
  if ((p === '/oauth/wikipedia' || p === '/oauth/wikipedia/poll') && m === 'GET') return wikiOauth(env, url, p.endsWith('/poll') ? 'poll' : '', h.CORS);
  if (p === '/feedback' && m === 'GET') return list(url, env, h);
  if (p === '/feedback' && m === 'POST') return submit(req, env, { ...h, ctx });
  const v = p.match(/^\/feedback\/(\d{1,9})\/vote$/);
  if (v && m === 'POST') return vote(req, env, +v[1], h);
  if (p === '/admin/feedback' && (m === 'GET' || m === 'POST')) return admin(req, env, h);
  if (p === '/admin/users' && (m === 'GET' || m === 'POST')) return adminUsers(req, env, h);
  if (p === '/admin/config' && (m === 'GET' || m === 'POST')) return adminConfig(req, env, h);
  return null;
}
