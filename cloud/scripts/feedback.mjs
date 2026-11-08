// Reads and moderates the website's feedback board. Needs the admin secret set with `wrangler secret put ADMIN_SECRET`.
//   ADMIN_SECRET=… npm run feedback                  every report and idea, newest first (emails included)
//   ADMIN_SECRET=… npm run feedback -- 12 planned    sets #12 to open, planned, done or hidden
const server = process.env.PRODIFY_CLOUD || 'https://prodify-cloud.gaalpos.workers.dev';
const secret = process.env.ADMIN_SECRET;
if (!secret) { console.error('Set ADMIN_SECRET first.'); process.exit(1); }
const [id, status] = process.argv.slice(2);
const r = await fetch(server + '/admin/feedback', id
  ? { method: 'POST', headers: { 'x-admin-secret': secret, 'content-type': 'application/json' }, body: JSON.stringify({ id: +id, status }) }
  : { headers: { 'x-admin-secret': secret } });
const d = await r.json();
if (!r.ok) { console.error(d.error || r.status); process.exit(1); }
if (id) { console.log(`#${id} is now ${status}.`); process.exit(0); }
for (const x of d.items) {
  console.log(`#${x.id} [${x.kind}] [${x.status}] 👍${x.votes}  ${x.title}`);
  console.log(`    ${new Date(x.created).toISOString().slice(0, 16).replace('T', ' ')} · ${[x.platform, x.version, x.section].filter(Boolean).join(' · ') || '-'}${x.email ? ' · ' + x.email : ''}`);
  console.log('    ' + x.body.replace(/\n/g, '\n    ') + '\n');
}
if (!d.items.length) console.log('No feedback yet.');
