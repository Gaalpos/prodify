/* Plans, purchases and license keys for Prodify Cloud.
   The app and the website show prices from GET /billing/catalog. Buying goes through the payment provider's hosted
   checkout (POST /billing/checkout, signed in); the provider's webhook (POST /billing/webhook) then changes the plan or
   unlocks themes. Until a provider is set up (PAY_PROVIDER plus its keys), checkout and webhook answer 503, so nothing
   can be bought by accident. Themes are also included with Plus and Pro while they last.
   Theme licenses are signed tokens (ECDSA P-256, LICENSE_KEY holds the private key); the app checks them offline with
   the public key it ships with, so a license works without an account. */

const MB = 1024 * 1024, GB = 1024 * MB;
// "basic" is the old name for Plus (accounts set by hand before payments); migration 0004 renames them.
export const PLANS = { free: 1 * GB, plus: 20 * GB, pro: 100 * GB, basic: 20 * GB };
export const PAID = ['plus', 'pro', 'basic'];
/* An account's storage limit in bytes; 0 means no limit. Hosted Prodify Cloud goes by the plan. A self-hosted server
   (SELFHOST=1) goes by STORAGE_LIMIT instead, the same for every account: empty or "unlimited" for no limit, or a size
   like 500MB, 50GB or 2TB. */
export function quotaOf(env, u) {
  if (env && env.SELFHOST === '1') {
    const m = String(env.STORAGE_LIMIT || '').trim().match(/^(\d+(?:\.\d+)?)\s*(MB|GB|TB)$/i);
    return m ? Math.round(+m[1] * { MB, GB, TB: 1024 * GB }[m[2].toUpperCase()]) : 0;
  }
  return PLANS[u.plan] || PLANS.free;
}
export const CATALOG = {
  plus_month: { kind: 'plan', plan: 'plus', period: 'month', eur: 0.99, usd: 0.99 },
  plus_year: { kind: 'plan', plan: 'plus', period: 'year', eur: 9.99, usd: 9.99 },
  pro_month: { kind: 'plan', plan: 'pro', period: 'month', eur: 2.99, usd: 2.99 },
  pro_year: { kind: 'plan', plan: 'pro', period: 'year', eur: 29.99, usd: 29.99 },
  themes: { kind: 'themes', eur: 2.99, usd: 2.99 },
};

/* Payment providers fill these in once one is chosen: checkout(env, user, id, item) → {url},
   portal(env, user) → {url}, and webhook(req, env, grant) which verifies the request and calls grant(). */
const PROVIDERS = {};
const provider = (env) => (env.PAY_PROVIDER && PROVIDERS[env.PAY_PROVIDER]) || null;

const enc = (s) => new TextEncoder().encode(s);
const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const sha = async (t) => hex(await crypto.subtle.digest('SHA-256', enc(t)));

// A license key: "PRODIFY-" + base64url(JSON {p: product, e: email, i: issued date, n: nonce}) + "." + signature.
export async function issueLicense(env, email, product = 'themes', source = 'manual') {
  if (!env.LICENSE_KEY) throw new Error('License signing is not set up (LICENSE_KEY)');
  const key = await crypto.subtle.importKey('jwk', JSON.parse(env.LICENSE_KEY), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const body = b64u(enc(JSON.stringify({ p: product, e: String(email || '').toLowerCase(), i: new Date().toISOString().slice(0, 10), n: b64u(crypto.getRandomValues(new Uint8Array(4))) })));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc('prodify-license:' + body));
  const lic = `PRODIFY-${body}.${b64u(sig)}`;
  await env.DB.prepare('INSERT INTO licenses (key_hash, email, product, source, created) VALUES (?, ?, ?, ?, ?)')
    .bind(await sha(lic), String(email || '').toLowerCase(), product, source, Date.now()).run();
  return lic;
}

async function mailLicense(env, email, lic) {
  if (!env.RESEND_API_KEY) return false;
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      from: env.MAIL_FROM || 'Prodify <onboarding@resend.dev>', to: [email], subject: 'Your Prodify themes license',
      text: `Thanks for supporting Prodify!\n\nYour license key for custom themes:\n\n${lic}\n\nIn Prodify, open Settings → Appearance → Custom themes and paste it in. If you use a Prodify Cloud account, themes are already unlocked on all your devices.\n`,
    }),
  });
  return res.ok;
}

/* What a purchase or renewal changes, called by a provider's webhook:
   {email | userId, plan, until} for subscriptions (plan 'free' when one ends), {email | userId, themes: true} for themes. */
export async function grant(env, g) {
  const user = g.userId ? await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(g.userId).first()
    : await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(String(g.email || '').toLowerCase()).first();
  if (g.plan) {
    if (!user) return { ok: false, error: 'No such user' };
    await env.DB.prepare('UPDATE users SET plan = ?, plan_until = ?, billing = COALESCE(?, billing) WHERE id = ?')
      .bind(g.plan, g.until || 0, g.billing ? JSON.stringify(g.billing) : null, user.id).run();
  }
  if (g.themes) {
    const email = (user && user.email) || g.email;
    if (user) await env.DB.prepare('UPDATE users SET themes = 1 WHERE id = ?').bind(user.id).run();
    const lic = await issueLicense(env, email, 'themes', 'purchase');
    await mailLicense(env, email, lic);
  }
  return { ok: true };
}

export function billingMe(u) {
  return { themes: !!u.themes || PAID.includes(u.plan), planUntil: u.plan_until || 0 };
}

/* Routes. pub: no sign-in needed (catalog, webhook, admin); signed: needs the session's user. */
export async function billingRoute(req, env, url, s, { json, fail }) {
  const p = url.pathname;
  if (p === '/billing/catalog' && req.method === 'GET') return json({ open: !!provider(env), plans: PLANS, items: CATALOG });
  if (p === '/billing/webhook' && req.method === 'POST') {
    const pv = provider(env);
    if (!pv) return fail(503, 'Payments are not set up');
    return pv.webhook(req, env, (g) => grant(env, g));
  }
  // POST /admin/license {email, product, send}: a license by hand (giveaways, support); ADMIN_SECRET.
  if (p === '/admin/license' && req.method === 'POST') {
    if (!env.ADMIN_SECRET || req.headers.get('x-admin-secret') !== env.ADMIN_SECRET) return fail(403, 'Forbidden');
    const { email, product, send } = await req.json().catch(() => ({}));
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || ''))) return fail(400, 'An email is needed');
    const lic = await issueLicense(env, email, product || 'themes', 'manual');
    const mailed = send ? await mailLicense(env, email, lic) : false;
    return json({ license: lic, mailed });
  }
  if (!p.startsWith('/billing/')) return null;
  if (p === '/billing/checkout' && req.method === 'POST') {
    const { item } = await req.json().catch(() => ({}));
    if (!CATALOG[item]) return fail(400, 'Unknown item');
    if (!s && CATALOG[item].kind !== 'themes') return fail(401, 'Sign in to Prodify Cloud to choose a plan');
    const pv = provider(env);
    if (!pv) return fail(503, 'Payments aren’t open yet. They’re coming soon.', { soon: true });
    return json(await pv.checkout(env, s ? s.user : null, item, CATALOG[item]));
  }
  if (!s) return fail(401, 'Please sign in again');
  if (p === '/billing/portal' && req.method === 'POST') {
    const pv = provider(env);
    if (!pv) return fail(503, 'Payments aren’t open yet. They’re coming soon.', { soon: true });
    return json(await pv.portal(env, s.user));
  }
  return fail(404, 'Not found');
}
