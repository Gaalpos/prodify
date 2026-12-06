import { purgeShares } from './shares.js';
/* Admin controls that need no database change: admin/config.json in R2 holds
   {signups: whether new Prodify Cloud accounts can be created (default yes), blocked: {userId: {email, at, reason}}}.
   It's read on demand and kept in memory for a few seconds. Also: deleting an account with everything in it, and
   emails to account holders (through Resend, like sign-in codes). */
let cache = null, cacheAt = 0;
export async function getConfig(env) {
  if (cache && Date.now() - cacheAt < 10000) return cache;
  let c = {};
  try { const o = await env.BLOBS.get('admin/config.json'); if (o) c = JSON.parse(await o.text()) || {}; } catch (e) {}
  // SIGNUPS=closed (a self-hosted server's setting) keeps new accounts out whatever the admin page says
  cache = { signups: env.SIGNUPS !== 'closed' && c.signups !== false, blocked: c.blocked && typeof c.blocked === 'object' ? c.blocked : {} };
  cacheAt = Date.now();
  return cache;
}
export async function setConfig(env, c) {
  await env.BLOBS.put('admin/config.json', JSON.stringify(c), { httpMetadata: { contentType: 'application/json' } });
  cache = c; cacheAt = Date.now();
}
export const CLOSED = 'New Prodify Cloud accounts are paused for now. If you already have one, you can sign in as usual.';
export const BLOCKED = 'This Prodify Cloud account is blocked. Your notes on your devices aren’t affected. Reply to the email you got about it if you think this is a mistake.';

// Removes an account and everything stored in it: files and photos, sessions, sign-in codes, license records; the email
// comes off any feedback it sent.
export async function purgeUser(env, u) {
  await purgeShares(env, u.id);
  for (let cursor; ; ) {
    const page = await env.BLOBS.list({ prefix: `${u.id}/`, cursor, limit: 1000 });
    const keys = page.objects.map((o) => o.key);
    if (keys.length) await env.BLOBS.delete(keys);
    if (!page.truncated) break;
    cursor = page.cursor;
  }
  // The licenses table arrives with the billing migration (0004); until then there are no license records to remove,
  // and naming a missing table would fail the whole batch after the files above are already gone.
  const lic = await env.DB.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'licenses'").first();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM objects WHERE user_id = ?').bind(u.id),
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(u.id),
    env.DB.prepare('DELETE FROM tickets WHERE user_id = ?').bind(u.id),
    env.DB.prepare('DELETE FROM codes WHERE email = ?').bind(u.email),
    ...(lic ? [env.DB.prepare('DELETE FROM licenses WHERE email = ?').bind(u.email)] : []),
    env.DB.prepare("UPDATE feedback SET email = '' WHERE email = ?").bind(u.email),
    env.DB.prepare('DELETE FROM users WHERE id = ?').bind(u.id),
  ]);
}

export async function sendMail(env, to, subject, text) {
  if (!env.RESEND_API_KEY) return false;
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from: env.MAIL_FROM || 'Prodify <onboarding@resend.dev>', to: [to], subject, text }),
  });
  return res.ok;
}
