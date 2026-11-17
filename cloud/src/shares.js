/* Shared task lists between Prodify Cloud accounts (migration 0005). Routes (signed in):
     PUT  /keys/me {pub}                       this account's public key
     GET  /keys?email=…                        someone's public key, to invite them
     GET  /shares                              my shares and invitations, with members
     GET  /shares/revs                         just their versions (polled while the app is open)
     POST /shares {id, wrapped}                start sharing a list (I'm its owner)
     POST /shares/<id>/invite {email, perm, wrapped}   owner: invite an account (edit | view)
     POST /shares/<id>/member {userId, perm | remove}  owner: change someone's permission or remove them
     POST /shares/<id>/accept | decline | leave
     DELETE /shares/<id>                       owner: stop sharing (removes it for everyone)
     GET  /shares/<id>/data                    the encrypted list (x-rev header)
     PUT  /shares/<id>/data  If-Match: rev     owner and "edit" members only
   The server stores keys and lists encrypted; it only checks who may read and who may write. */
const MAX_SHARE = 1024 * 1024;
const ID_RX = /^[A-Za-z0-9_-]{16,40}$/;
const PERMS = ['edit', 'view'];

async function members(env, sid) {
  const { results } = await env.DB.prepare('SELECT m.user_id, m.perm, m.status, u.email FROM share_members m JOIN users u ON u.id = m.user_id WHERE m.share_id = ? ORDER BY m.created').bind(sid).all();
  return results.map((r) => ({ userId: r.user_id, email: r.email, perm: r.perm, status: r.status }));
}
const mine = (env, sid, uid) => env.DB.prepare('SELECT m.*, s.owner_id, s.rev, s.updated FROM share_members m JOIN shares s ON s.id = m.share_id WHERE m.share_id = ? AND m.user_id = ?').bind(sid, uid).first();

export async function sharesRoute(req, env, url, s, { json, fail, CORS = {} }) {
  const p = url.pathname, m = req.method, u = s.user, now = Date.now();
  const body = async () => req.json().catch(() => ({}));
  if (p === '/keys/me' && m === 'PUT') {
    const { pub } = await body();
    if (typeof pub !== 'string' || pub.length > 600) return fail(400, 'Bad key');
    await env.DB.prepare('INSERT INTO user_keys (user_id, pub, updated) VALUES (?, ?, ?) ON CONFLICT (user_id) DO UPDATE SET pub = excluded.pub, updated = excluded.updated').bind(u.id, pub, now).run();
    return json({ ok: true });
  }
  if (p === '/keys' && m === 'GET') {
    const email = String(url.searchParams.get('email') || '').trim().toLowerCase();
    const r = await env.DB.prepare('SELECT u.id, k.pub FROM users u LEFT JOIN user_keys k ON k.user_id = u.id WHERE u.email = ?').bind(email).first();
    if (!r) return fail(404, 'No Prodify Cloud account uses that email');
    if (!r.pub) return fail(409, 'That account hasn’t opened a recent version of Prodify yet, so it can’t receive shared lists. Ask them to update and sign in.');
    if (r.id === u.id) return fail(400, 'That’s your own account');
    return json({ userId: r.id, pub: r.pub });
  }
  // GET /shares/revs: just each share's version and my status — the app asks every few seconds while it's open
  if (p === '/shares/revs' && m === 'GET') {
    const { results } = await env.DB.prepare('SELECT m.share_id AS id, m.status, s.rev FROM share_members m JOIN shares s ON s.id = m.share_id WHERE m.user_id = ?').bind(u.id).all();
    return json({ revs: results });
  }
  if (p === '/shares' && m === 'GET') {
    const { results } = await env.DB.prepare('SELECT m.share_id, m.perm, m.status, m.wrapped, m.invited_by, s.owner_id, s.rev, s.updated FROM share_members m JOIN shares s ON s.id = m.share_id WHERE m.user_id = ?').bind(u.id).all();
    const out = [];
    for (const r of results) {
      const by = await env.DB.prepare('SELECT email FROM users WHERE id = ?').bind(r.invited_by).first();
      out.push({ id: r.share_id, perm: r.perm, status: r.status, wrapped: r.wrapped, rev: r.rev, updated: r.updated, owner: r.owner_id === u.id, invitedBy: by ? by.email : '', members: await members(env, r.share_id) });
    }
    return json({ shares: out });
  }
  if (p === '/shares' && m === 'POST') {
    const { id, wrapped } = await body();
    if (!ID_RX.test(String(id || '')) || typeof wrapped !== 'string' || wrapped.length > 2000) return fail(400, 'Bad request');
    if (await env.DB.prepare('SELECT 1 FROM shares WHERE id = ?').bind(id).first()) return fail(409, 'That share already exists');
    await env.DB.batch([
      env.DB.prepare('INSERT INTO shares (id, owner_id, rev, size, updated, created) VALUES (?, ?, 0, 0, ?, ?)').bind(id, u.id, now, now),
      env.DB.prepare("INSERT INTO share_members (share_id, user_id, perm, wrapped, status, invited_by, created) VALUES (?, ?, 'owner', ?, 'accepted', ?, ?)").bind(id, u.id, wrapped, u.id, now),
    ]);
    return json({ ok: true });
  }
  const sm = p.match(/^\/shares\/([A-Za-z0-9_-]{16,40})(?:\/(invite|member|accept|decline|leave|data))?$/);
  if (!sm) return null;
  const sid = sm[1], act = sm[2] || '', me = await mine(env, sid, u.id);
  if (!me) return fail(404, 'No such shared list');
  const owner = me.perm === 'owner';
  if (!act && m === 'DELETE') {
    if (!owner) return fail(403, 'Only the owner can stop sharing');
    await env.BLOBS.delete(`shares/${sid}`);
    await env.DB.batch([env.DB.prepare('DELETE FROM share_members WHERE share_id = ?').bind(sid), env.DB.prepare('DELETE FROM shares WHERE id = ?').bind(sid)]);
    return json({ ok: true });
  }
  if (act === 'invite' && m === 'POST') {
    if (!owner) return fail(403, 'Only the owner can invite people');
    const { email, perm, wrapped } = await body();
    if (!PERMS.includes(perm) || typeof wrapped !== 'string' || wrapped.length > 2000) return fail(400, 'Bad request');
    const t = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(String(email || '').trim().toLowerCase()).first();
    if (!t) return fail(404, 'No Prodify Cloud account uses that email');
    if (t.id === u.id) return fail(400, 'That’s your own account');
    const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM share_members WHERE share_id = ?').bind(sid).first();
    if (n.n >= 50) return fail(400, 'A list can be shared with up to 50 people');
    await env.DB.prepare("INSERT INTO share_members (share_id, user_id, perm, wrapped, status, invited_by, created) VALUES (?, ?, ?, ?, 'pending', ?, ?) ON CONFLICT (share_id, user_id) DO UPDATE SET perm = excluded.perm, wrapped = excluded.wrapped").bind(sid, t.id, perm, wrapped, u.id, now).run();
    return json({ ok: true, members: await members(env, sid) });
  }
  if (act === 'member' && m === 'POST') {
    if (!owner) return fail(403, 'Only the owner can change who has access');
    const { userId, perm, remove } = await body();
    if (userId === u.id) return fail(400, 'You own this list');
    if (remove) await env.DB.prepare('DELETE FROM share_members WHERE share_id = ? AND user_id = ?').bind(sid, String(userId || '')).run();
    else if (PERMS.includes(perm)) await env.DB.prepare('UPDATE share_members SET perm = ? WHERE share_id = ? AND user_id = ?').bind(perm, sid, String(userId || '')).run();
    else return fail(400, 'Bad request');
    return json({ ok: true, members: await members(env, sid) });
  }
  if (act === 'accept' && m === 'POST') {
    await env.DB.prepare("UPDATE share_members SET status = 'accepted' WHERE share_id = ? AND user_id = ?").bind(sid, u.id).run();
    return json({ ok: true });
  }
  if ((act === 'decline' || act === 'leave') && m === 'POST') {
    if (owner) return fail(400, 'The owner stops sharing instead');
    await env.DB.prepare('DELETE FROM share_members WHERE share_id = ? AND user_id = ?').bind(sid, u.id).run();
    return json({ ok: true });
  }
  if (act === 'data') {
    if (me.status !== 'accepted') return fail(403, 'Accept the invitation first');
    if (m === 'GET') {
      const o = await env.BLOBS.get(`shares/${sid}`);
      if (!o) return new Response(null, { status: 204, headers: { 'x-rev': String(me.rev), ...CORS } });
      return new Response(o.body, { headers: { 'content-type': 'application/octet-stream', 'x-rev': String(me.rev), 'cache-control': 'no-store', ...CORS } });
    }
    if (m === 'PUT') {
      if (me.perm === 'view') return fail(403, 'You can view this list but not change it');
      const want = parseInt(req.headers.get('if-match') || '-1', 10);
      if (want !== me.rev) return fail(409, 'Changed by someone else', { rev: me.rev });
      const b = await req.arrayBuffer();
      if (b.byteLength > MAX_SHARE) return fail(413, 'That list is too large to share');
      await env.BLOBS.put(`shares/${sid}`, b);
      const r = await env.DB.prepare('UPDATE shares SET rev = rev + 1, size = ?, updated = ? WHERE id = ? AND rev = ?').bind(b.byteLength, now, sid, want).run();
      if (!r.meta.changes) return fail(409, 'Changed by someone else');
      return json({ rev: want + 1 });
    }
  }
  return fail(404, 'Not found');
}

// Account deletion: lists it owns stop being shared; it leaves the others; its key goes.
export async function purgeShares(env, uid) {
  const own = await env.DB.prepare('SELECT id FROM shares WHERE owner_id = ?').bind(uid).all().catch(() => ({ results: [] }));
  for (const r of own.results || []) {
    await env.BLOBS.delete(`shares/${r.id}`);
    await env.DB.batch([env.DB.prepare('DELETE FROM share_members WHERE share_id = ?').bind(r.id), env.DB.prepare('DELETE FROM shares WHERE id = ?').bind(r.id)]);
  }
  await env.DB.prepare('DELETE FROM share_members WHERE user_id = ?').bind(uid).run().catch(() => {});
  await env.DB.prepare('DELETE FROM user_keys WHERE user_id = ?').bind(uid).run().catch(() => {});
}
