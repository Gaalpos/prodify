/* Prodify Cloud: sync storage for Prodify Plus (Cloudflare Worker + D1 + R2).
   The app encrypts everything before upload (contents and names), so this server only ever handles opaque bytes.
   It signs people in with a password or an emailed code, plus an authenticator code when two-step verification is
   on, keeps each user's objects with a revision number for safe concurrent
   edits, tells devices what changed since they last looked, and enforces the storage of each plan.
   It also serves the web app (static files in web/, see wrangler.toml) and the website's downloads and feedback
   board (public.js). */

import { publicRoute } from './public.js';
import { getConfig, purgeUser, CLOSED, BLOCKED } from './admin.js';
import { sharesRoute } from './shares.js';
import { PLANS, billingMe, billingRoute, quotaOf } from './billing.js';

const MB = 1024 * 1024, GB = 1024 * MB;
// Storage per plan: PLANS in billing.js.
const MAX_OBJECT = 25 * MB;
const CODE_TTL = 10 * 60 * 1000, CODE_TRIES = 5, CODE_GAP = 60 * 1000;
const ID_RX = /^(account|r\/[0-9a-f]{32}|a\/[A-Za-z0-9._-]{1,200})$/;
const EMAIL_RX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
// Passwords: the app stretches the password (PBKDF2, salted with the email) and sends only that verifier, 64 hex chars.
const PW_RX = /^[0-9a-f]{64}$/, PW_FAILS = 10, PW_LOCK = 15 * 60 * 1000, FRESH = 15 * 60 * 1000;
// Two-step verification: after the password or email code, a ticket waits up to 10 minutes for the authenticator code.
const TICKET_TTL = 10 * 60 * 1000, TICKET_TRIES = 5, BACKUP_N = 8;

// The app calls from tauri://localhost, http://tauri.localhost or a browser; sessions use a bearer token, not cookies.
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, PUT, POST, DELETE, OPTIONS',
  'access-control-allow-headers': 'authorization, content-type, if-match, x-admin-secret',
  'access-control-expose-headers': 'x-rev',
};
const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...CORS, ...headers } });
const fail = (status, error, extra = {}) => json({ error, ...extra }, status);

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const sha = async (text) => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
const random = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const code6 = () => String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0');

const me = (u, env) => ({ email: u.email, plan: u.plan === 'basic' ? 'plus' : u.plan, used: u.used, quota: quotaOf(env, u), seq: u.seq, pw: !!u.pw_hash, mfa: !!u.totp, ...billingMe(u) });
const pwHash = (salt, pw) => sha('pw:' + salt + ':' + pw);

// TOTP (RFC 6238): 30-second steps, 6 digits, HMAC-SHA1, as every authenticator app expects.
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const b32enc = (bytes) => { let bits = 0, val = 0, out = ''; for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } } if (bits) out += B32[(val << (5 - bits)) & 31]; return out; };
const b32dec = (str) => { let bits = 0, val = 0; const out = []; for (const c of str.replace(/=+$/, '')) { val = (val << 5) | B32.indexOf(c); bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } } return new Uint8Array(out); };
async function totpAt(secret, step) {
  const key = await crypto.subtle.importKey('raw', b32dec(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const msg = new Uint8Array(8); let x = step; for (let i = 7; i >= 0; i--) { msg[i] = x & 255; x = Math.floor(x / 256); }
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg)), o = h[19] & 15;
  return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1000000).padStart(6, '0');
}
// The matching step (one either side of now, for clock drift), or 0. A step is never accepted twice.
async function totpCheck(secret, code, last) {
  const now = Math.floor(Date.now() / 30000);
  for (const st of [now, now - 1, now + 1]) if (st > (last || 0) && (await totpAt(secret, st)) === code) return st;
  return 0;
}
// An authenticator code or one of the backup codes (each works once). Returns the columns to update, or null.
async function secondFactor(u, raw) {
  const code = String(raw || '').trim().toLowerCase();
  if (/^\d{6}$/.test(code)) { const st = await totpCheck(u.totp, code, u.totp_last); return st ? { totp_last: st } : null; }
  const left = JSON.parse(u.backup || '[]'), h = await sha('bk:' + code.replace(/[^0-9a-f]/g, '')), i = left.indexOf(h);
  if (i < 0) return null;
  left.splice(i, 1);
  return { backup: JSON.stringify(left) };
}
const setCols = (env, id, cols) => env.DB.prepare(`UPDATE users SET ${Object.keys(cols).map((k) => k + ' = ?').join(', ')} WHERE id = ?`).bind(...Object.values(cols), id).run();

async function newSession(env, user, device) {
  if ((await getConfig(env)).blocked[user.id]) return fail(403, BLOCKED, { blocked: true });
  const token = random(32), now = Date.now();
  await env.DB.prepare('INSERT INTO sessions (token_hash, user_id, device, created, last_used) VALUES (?, ?, ?, ?, ?)')
    .bind(await sha(token), user.id, String(device || '').slice(0, 80), now, now).run();
  return json({ token, me: me(user, env) });
}
// After the first factor: a session, or, with two-step verification on, a ticket for the authenticator code.
async function firstFactorOk(env, user, device) {
  if (!user.totp) return newSession(env, user, device);
  const ticket = random(24), now = Date.now();
  await env.DB.prepare('DELETE FROM tickets WHERE expires < ?').bind(now).run();
  await env.DB.prepare('INSERT INTO tickets (hash, user_id, device, expires, tries, created) VALUES (?, ?, ?, ?, 0, ?)')
    .bind(await sha(ticket), user.id, String(device || '').slice(0, 80), now + TICKET_TTL, now).run();
  return json({ mfa: ticket });
}

async function sendCode(env, email, code) {
  if (!env.RESEND_API_KEY) throw new Error('Email sending is not set up (RESEND_API_KEY)');
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      from: env.MAIL_FROM || 'Prodify <onboarding@resend.dev>',
      to: [email],
      subject: `${code} is your Prodify code`,
      text: `Your Prodify sign-in code is ${code}\n\nIt expires in 10 minutes. If you didn't ask for it, you can ignore this email.`,
    }),
  });
  if (!res.ok) throw new Error(`Could not send the email (${res.status})`);
}

// POST /auth/start {email}: emails a 6-digit code (in local development it's returned instead).
async function authStart(req, env) {
  const { email: raw } = await req.json().catch(() => ({}));
  const email = String(raw || '').trim().toLowerCase();
  if (!EMAIL_RX.test(email) || email.length > 254) return fail(400, 'That email doesn’t look right');
  // with new accounts paused, codes only go to people who already have one
  if (!(await getConfig(env)).signups && !(await env.DB.prepare('SELECT 1 FROM users WHERE email = ?').bind(email).first())) return fail(403, CLOSED, { closed: true });
  const now = Date.now();
  const prev = await env.DB.prepare('SELECT created FROM codes WHERE email = ?').bind(email).first();
  if (prev && now - prev.created < CODE_GAP) return fail(429, 'Please wait a minute before asking for another code');
  const code = code6();
  await env.DB.prepare('INSERT OR REPLACE INTO codes (email, code_hash, expires, tries, created) VALUES (?, ?, ?, 0, ?)')
    .bind(email, await sha(email + ':' + code), now + CODE_TTL, now).run();
  if (env.DEV === '1') return json({ ok: true, devCode: code });
  // A self-hosted server without email (no RESEND_API_KEY): the code goes to the server's log for its admin to pass on
  if (env.SELFHOST === '1' && !env.RESEND_API_KEY) {
    console.log(`[sign-in code] ${email}: ${code} (expires in 10 minutes)`);
    return json({ ok: true, logged: true });
  }
  await sendCode(env, email, code);
  return json({ ok: true });
}

// POST /auth/verify {email, code, device}: signs in (creating the user on first sign-in) and returns a session token.
async function authVerify(req, env) {
  const body = await req.json().catch(() => ({}));
  const email = String(body.email || '').trim().toLowerCase(), code = String(body.code || '').replace(/\D/g, '');
  const row = await env.DB.prepare('SELECT * FROM codes WHERE email = ?').bind(email).first();
  const now = Date.now();
  if (!row || row.expires < now || row.tries >= CODE_TRIES) return fail(401, 'That code has expired. Ask for a new one.');
  if ((await sha(email + ':' + code)) !== row.code_hash) {
    await env.DB.prepare('UPDATE codes SET tries = tries + 1 WHERE email = ?').bind(email).run();
    return fail(401, 'That code isn’t right');
  }
  await env.DB.prepare('DELETE FROM codes WHERE email = ?').bind(email).run();
  let user = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  if (!user) {
    if (!(await getConfig(env)).signups) return fail(403, CLOSED, { closed: true });
    await env.DB.prepare('INSERT INTO users (id, email, created) VALUES (?, ?, ?)').bind(random(16), email, now).run();
    user = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  }
  return firstFactorOk(env, user, body.device);
}

// POST /auth/login {email, pw, device}: signs in with the password verifier. Ten wrong tries lock it for 15 minutes.
async function authLogin(req, env) {
  const body = await req.json().catch(() => ({}));
  const email = String(body.email || '').trim().toLowerCase(), pw = String(body.pw || '');
  const wrong = () => fail(401, 'Wrong email or password');
  if (!EMAIL_RX.test(email) || !PW_RX.test(pw)) return wrong();
  const user = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  if (!user || !user.pw_hash) return wrong();
  const now = Date.now();
  if (user.lock_until > now) return fail(429, 'Too many wrong passwords. Try again in 15 minutes, or sign in with an email code.');
  if ((await pwHash(user.pw_salt, pw)) !== user.pw_hash) {
    const fails = user.fails + 1;
    await setCols(env, user.id, fails >= PW_FAILS ? { fails: 0, lock_until: now + PW_LOCK } : { fails });
    return wrong();
  }
  if (user.fails) await setCols(env, user.id, { fails: 0 });
  return firstFactorOk(env, user, body.device);
}

// POST /auth/mfa {ticket, code}: the authenticator (or backup) code that finishes signing in.
async function authMfa(req, env) {
  const body = await req.json().catch(() => ({}));
  const h = await sha(String(body.ticket || '')), now = Date.now();
  const t = await env.DB.prepare('SELECT * FROM tickets WHERE hash = ?').bind(h).first();
  if (!t || t.expires < now || t.tries >= TICKET_TRIES) return fail(401, 'That took too long. Please sign in again.', { restart: true });
  const user = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(t.user_id).first();
  const cols = user && user.totp ? await secondFactor(user, body.code) : null;
  if (!cols) {
    await env.DB.prepare('UPDATE tickets SET tries = tries + 1 WHERE hash = ?').bind(h).run();
    return fail(401, 'That code isn’t right');
  }
  await setCols(env, user.id, cols);
  await env.DB.prepare('DELETE FROM tickets WHERE hash = ?').bind(h).run();
  return newSession(env, user, t.device);
}

// POST /auth/password {pw, old}: sets or changes the password. Changing it needs the old one, unless this device
// signed in within the last 15 minutes (how a forgotten password is replaced: sign in with an email code first).
async function setPassword(req, env, s) {
  const body = await req.json().catch(() => ({})), u = s.user, pw = String(body.pw || '');
  if (!PW_RX.test(pw)) return fail(400, 'Bad password');
  if (u.pw_hash && !(body.old && (await pwHash(u.pw_salt, String(body.old))) === u.pw_hash) && Date.now() - s.created > FRESH)
    return fail(403, 'Your current password isn’t right');
  const salt = random(16);
  await setCols(env, u.id, { pw_salt: salt, pw_hash: await pwHash(salt, pw), fails: 0, lock_until: 0 });
  return json({ ok: true });
}

/* POST /account/delete {pw}: deletes the account for good. Needs the password (the app's verifier), or, for an account
   without one, a session signed in within the last 15 minutes. Removes every stored file and photo, the account,
   its sessions and sign-in codes and its license records, and takes the email off any feedback it sent. */
async function deleteAccount(req, env, s) {
  const body = await req.json().catch(() => ({})), u = s.user;
  if (u.pw_hash) {
    if (!(body.pw && (await pwHash(u.pw_salt, String(body.pw))) === u.pw_hash)) return fail(403, 'That password isn’t right');
  } else if (Date.now() - s.created > FRESH) return fail(403, 'Please sign in again, then delete the account');
  await purgeUser(env, u);
  return json({ ok: true });
}

// Two-step verification. POST /mfa/setup: a new secret to scan (not active yet). POST /mfa/enable {code}: turns it on
// once the app shows the right code, and returns the backup codes (shown once). POST /mfa/disable {code}: turns it off.
async function mfaSetup(env, u) {
  const secret = b32enc(crypto.getRandomValues(new Uint8Array(20)));
  await setCols(env, u.id, { totp_new: secret });
  return json({ secret, uri: `otpauth://totp/Prodify:${encodeURIComponent(u.email)}?secret=${secret}&issuer=Prodify&digits=6&period=30` });
}
async function mfaEnable(req, env, u) {
  const { code } = await req.json().catch(() => ({}));
  if (!u.totp_new) return fail(400, 'Start again: scan a new code');
  const st = await totpCheck(u.totp_new, String(code || '').trim(), 0);
  if (!st) return fail(400, 'That code isn’t right. Check the time on your phone is correct.');
  const codes = [...Array(BACKUP_N)].map(() => random(5)), hashes = await Promise.all(codes.map((c) => sha('bk:' + c)));
  await setCols(env, u.id, { totp: u.totp_new, totp_new: null, totp_last: st, backup: JSON.stringify(hashes) });
  return json({ backup: codes.map((c) => c.slice(0, 5) + '-' + c.slice(5)), me: me({ ...u, totp: u.totp_new }, env) });
}
async function mfaDisable(req, env, u) {
  const { code } = await req.json().catch(() => ({}));
  const cols = u.totp ? await secondFactor(u, code) : {};
  if (!cols) return fail(400, 'That code isn’t right');
  await setCols(env, u.id, { totp: null, totp_new: null, backup: null });
  return json({ ok: true, me: me({ ...u, totp: null }, env) });
}

async function signedIn(req, env) {
  const m = (req.headers.get('authorization') || '').match(/^Bearer ([0-9a-f]{64})$/);
  if (!m) return null;
  const h = await sha(m[1]);
  const row = await env.DB.prepare('SELECT u.*, s.created AS s_created FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?').bind(h).first();
  if (!row) return null;
  if ((await getConfig(env)).blocked[row.id]) return null;
  await env.DB.prepare('UPDATE sessions SET last_used = ? WHERE token_hash = ?').bind(Date.now(), h).run();
  const { s_created, ...user } = row;
  return { user, tokenHash: h, created: s_created };
}

// GET /changes?since=N: objects changed after seq N, oldest first (up to 1000 at a time).
async function changes(url, env, user) {
  const since = Math.max(0, parseInt(url.searchParams.get('since') || '0', 10) || 0);
  const { results } = await env.DB.prepare('SELECT id, rev, size, deleted, seq, updated FROM objects WHERE user_id = ? AND seq > ? ORDER BY seq LIMIT 1000')
    .bind(user.id, since).all();
  const seq = results.length ? results[results.length - 1].seq : Math.max(since, 0);
  return json({ items: results, seq, more: results.length === 1000, me: me(user, env) });
}

async function getObject(env, user, id) {
  const row = await env.DB.prepare('SELECT rev, deleted FROM objects WHERE user_id = ? AND id = ?').bind(user.id, id).first();
  if (!row || row.deleted) return fail(404, 'Not found');
  const obj = await env.BLOBS.get(`${user.id}/${id}`);
  if (!obj) return fail(404, 'Not found');
  return new Response(obj.body, { headers: { 'content-type': 'application/octet-stream', 'x-rev': String(row.rev), ...CORS } });
}

// PUT /obj/<id> with If-Match: <rev the device last saw> (0 for a new object). A stale rev gets 409 and the
// current rev, so the device fetches, merges and tries again instead of overwriting someone else's change.
async function putObject(req, env, user, id) {
  const want = parseInt(req.headers.get('if-match') || '-1', 10);
  const row = await env.DB.prepare('SELECT rev, size, deleted FROM objects WHERE user_id = ? AND id = ?').bind(user.id, id).first();
  const cur = row ? row.rev : 0;
  if (want !== cur) return fail(409, 'Changed on another device', { rev: cur });
  const body = await req.arrayBuffer();
  if (body.byteLength > MAX_OBJECT) return fail(413, 'That file is too large for cloud sync', { max: MAX_OBJECT });
  const quota = quotaOf(env, user), old = row && !row.deleted ? row.size : 0;
  const used = user.used - old + body.byteLength;
  if (quota && body.byteLength > old && used > quota) return fail(413, 'Your cloud storage is full', { quota: 'full', used: user.used, limit: quota });
  await env.BLOBS.put(`${user.id}/${id}`, body);
  const now = Date.now(), rev = cur + 1;
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET seq = seq + 1, used = ? WHERE id = ?').bind(Math.max(0, used), user.id),
    env.DB.prepare(`INSERT INTO objects (user_id, id, rev, size, deleted, seq, updated) VALUES (?, ?, ?, ?, 0, (SELECT seq FROM users WHERE id = ?), ?)
      ON CONFLICT (user_id, id) DO UPDATE SET rev = excluded.rev, size = excluded.size, deleted = 0, seq = excluded.seq, updated = excluded.updated`)
      .bind(user.id, id, rev, body.byteLength, user.id, now),
  ]);
  return json({ rev });
}

// DELETE /obj/<id> with If-Match: leaves a tombstone (so other devices delete it too) and frees the space.
async function deleteObject(req, env, user, id) {
  const want = parseInt(req.headers.get('if-match') || '-1', 10);
  const row = await env.DB.prepare('SELECT rev, size, deleted FROM objects WHERE user_id = ? AND id = ?').bind(user.id, id).first();
  if (!row || row.deleted) return json({ rev: row ? row.rev : 0 });
  if (want !== row.rev) return fail(409, 'Changed on another device', { rev: row.rev });
  await env.BLOBS.delete(`${user.id}/${id}`);
  const rev = row.rev + 1;
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET seq = seq + 1, used = MAX(0, used - ?) WHERE id = ?').bind(row.size, user.id),
    env.DB.prepare('UPDATE objects SET rev = ?, size = 0, deleted = 1, seq = (SELECT seq FROM users WHERE id = ?), updated = ? WHERE user_id = ? AND id = ?')
      .bind(rev, user.id, Date.now(), user.id, id),
  ]);
  return json({ rev });
}

// POST /admin/plan {email, plan}: sets someone's plan by hand until payments are connected.
async function adminPlan(req, env) {
  if (!env.ADMIN_SECRET || req.headers.get('x-admin-secret') !== env.ADMIN_SECRET) return fail(403, 'Forbidden');
  const { email, plan } = await req.json().catch(() => ({}));
  if (!PLANS[plan] || plan === 'basic') return fail(400, 'Plan must be free, plus or pro');
  const r = await env.DB.prepare('UPDATE users SET plan = ? WHERE email = ?').bind(plan, String(email || '').toLowerCase()).run();
  return r.meta.changes ? json({ ok: true }) : fail(404, 'No such user');
}

export default {
  async fetch(req, env, ctx) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const url = new URL(req.url), p = url.pathname;
    try {
      if (p === '/' && req.method === 'GET') return json({ service: 'Prodify Cloud', ok: true });
      // GET /status: whether new accounts can be created (the app and website show a note while they can't)
      if (p === '/status' && req.method === 'GET') return json({ signups: (await getConfig(env)).signups, ...(env.SELFHOST === '1' ? { selfhost: true } : {}) });
      const pub = await publicRoute(req, env, ctx, url, { json, fail, sha, CORS });
      if (pub) return pub;
      if (p === '/auth/start' && req.method === 'POST') return await authStart(req, env);
      if (p === '/auth/verify' && req.method === 'POST') return await authVerify(req, env);
      if (p === '/auth/login' && req.method === 'POST') return await authLogin(req, env);
      if (p === '/auth/mfa' && req.method === 'POST') return await authMfa(req, env);
      if (p === '/admin/plan' && req.method === 'POST') return await adminPlan(req, env);
      if (p === '/billing/catalog' || p === '/billing/webhook' || p === '/admin/license') return await billingRoute(req, env, url, null, { json, fail });
      // themes can be bought without an account (the provider asks for an email and the license is mailed there)
      if (p === '/billing/checkout' && !req.headers.get('authorization')) return await billingRoute(req, env, url, null, { json, fail });
      const s = await signedIn(req, env);
      if (!s) return fail(401, 'Please sign in again');
      if (p === '/me' && req.method === 'GET') return json(me(s.user, env));
      if (p === '/auth/logout' && req.method === 'POST') {
        await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(s.tokenHash).run();
        return json({ ok: true });
      }
      if (p === '/auth/password' && req.method === 'POST') return await setPassword(req, env, s);
      if (p === '/account/delete' && req.method === 'POST') return await deleteAccount(req, env, s);
      if (p === '/mfa/setup' && req.method === 'POST') return await mfaSetup(env, s.user);
      if (p === '/mfa/enable' && req.method === 'POST') return await mfaEnable(req, env, s.user);
      if (p === '/mfa/disable' && req.method === 'POST') return await mfaDisable(req, env, s.user);
      if (p === '/changes' && req.method === 'GET') return await changes(url, env, s.user);
      if (p.startsWith('/billing/')) return await billingRoute(req, env, url, s, { json, fail });
      if (p === '/keys/me' || p === '/keys' || p === '/shares' || p.startsWith('/shares/')) { const r = await sharesRoute(req, env, url, s, { json, fail, CORS }); if (r) return r; }
      if (p.startsWith('/obj/')) {
        const id = decodeURIComponent(p.slice(5));
        if (!ID_RX.test(id)) return fail(400, 'Bad object id');
        if (req.method === 'GET') return await getObject(env, s.user, id);
        if (req.method === 'PUT') return await putObject(req, env, s.user, id);
        if (req.method === 'DELETE') return await deleteObject(req, env, s.user, id);
      }
      return fail(404, 'Not found');
    } catch (e) {
      return fail(500, String((e && e.message) || e));
    }
  },
};
