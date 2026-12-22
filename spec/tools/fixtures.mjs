#!/usr/bin/env node
// Checks the golden fixtures in spec/fixtures against the desktop app's own code (src/app.js).
//
//   node spec/tools/fixtures.mjs            check: every expected file still matches what app.js produces
//   node spec/tools/fixtures.mjs --write    rewrite the expected files from app.js (after a deliberate format change)
//   node spec/tools/fixtures.mjs --write-crypto   also make new encryption test vectors (new random keys)
//
// For a Markdown input <name>.md the expected files are <name>.json (what it parses to, with the field names the
// spec uses) and <name>.out.md (what the app writes back after reading it). The Android app's tests read the same files.
import { readFileSync, writeFileSync, readdirSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, basename } from 'node:path';
import { loadApp } from './appjs.mjs';

const ROOT = fileURLToPath(new URL('../fixtures/', import.meta.url));
const WRITE = process.argv.includes('--write') || process.argv.includes('--write-crypto');
const WRITE_CRYPTO = process.argv.includes('--write-crypto');
const a = loadApp({ today: '2026-01-01' });
let failures = 0, checked = 0;

const json = x => JSON.stringify(x, null, 2) + '\n';
function expect(file, actual) {
  checked++;
  const p = join(ROOT, file);
  if (WRITE) { writeFileSync(p, actual); return }
  const want = existsSync(p) ? readFileSync(p, 'utf8') : null;
  if (want === actual) return;
  failures++;
  console.error(`✗ ${file}${want === null ? ' is missing (run with --write)' : ' differs from what app.js produces'}`);
  if (want !== null) {
    const w = want.split('\n'), g = actual.split('\n');
    for (let i = 0; i < Math.max(w.length, g.length); i++) if (w[i] !== g[i]) {
      console.error(`  line ${i + 1}\n    expected: ${JSON.stringify(w[i])}\n    app.js:   ${JSON.stringify(g[i])}`);
      break;
    }
  }
}
const inputs = dir => readdirSync(join(ROOT, dir)).filter(f => f.endsWith('.md') && !f.endsWith('.out.md')).sort();
const read = (dir, f) => readFileSync(join(ROOT, dir, f), 'utf8');

// Spec field names for what app.js parses (app.js uses short internal names).
const canon = {
  task: t => ({ done: t.done, title: t.title, due: t.due, remind: t.rem, project: t.proj, list: t.list, added: t.added,
    doneOn: t.doneOn, status: t.col, repeat: t.rep, priority: t.pri, subtasks: t.subs.map(s => ({ done: s.done, title: s.title })) }),
  event: e => ({ date: e.date, start: e.start, end: e.end, title: e.title, repeat: e.rep, every: e.every, days: e.days }),
  birthday: b => ({ month: b.m, day: b.d, name: b.name, year: b.y }),
  mood: m => ({ date: m.d, time: m.t, mood: m.m, emotions: m.emos }),
  project: p => ({ id: p.id, name: p.name, status: p.status, created: p.created, color: p.color, symbol: p.symbol, emoji: p.emoji,
    description: p.desc, notes: p.notes, milestones: p.ms.map(m => ({ done: m.done, date: m.d, title: m.t })),
    files: p.files.map(f => ({ kind: f.k, title: f.title, url: f.url, attachment: f.att })) }),
  habit: h => ({ id: h.id, name: h.name, kind: h.kind, period: h.period, health: h.health, link: h.link, goal: h.cmp,
    target: h.target, unit: h.unit, symbol: h.symbol, emoji: h.emoji, after: h.after, created: h.created, log: h.log }),
};

// One file in, parsed JSON and written-back Markdown out.
function fileKind(dir, path, parse, write) {
  for (const f of inputs(dir)) {
    const name = basename(f, '.md'), key = path(name);
    a.FS = { [key]: read(dir, f) };
    const parsed = parse(key, name);
    expect(`${dir}/${name}.json`, json(parsed.out));
    write(parsed.raw, key);
    expect(`${dir}/${name}.out.md`, a.FS[key]);
  }
}

fileKind('tasks', () => 'tasks.md', k => { const r = a.parseTasks(a.FS[k]); return { raw: r, out: r.map(canon.task) } }, r => a.putTasks(r));
// Next due date of a repeating task (JavaScript date overflow: Jan 31 + 1 month = Mar 3).
{
  const cases = [];
  for (const d of ['2026-01-01', '2026-01-02', '2026-01-03', '2026-01-31', '2026-12-31', '2028-02-29'])
    for (const r of ['daily', 'weekdays', 'weekly', 'monthly', 'yearly']) cases.push({ from: d, repeat: r, next: a.repNext(d, r) });
  expect('tasks/repeat.json', json(cases));
}
fileKind('events', () => 'events.md', () => { const r = a.events(); return { raw: r, out: r.map(canon.event) } }, r => a.putEvents(r));
fileKind('birthdays', () => 'birthdays.md', () => { const r = a.bdays(); return { raw: r, out: r.map(canon.birthday) } }, r => a.bdWrite(r));
fileKind('moods', () => 'journal/moods.md', () => { const r = a.moodsRead(); return { raw: r, out: r.map(canon.mood) } }, r => a.moodsWrite(r));
fileKind('notes', n => `notes/${n}.md`, k => { const r = a.readNote(a.FS[k]); return { raw: r, out: { properties: r.fm, body: r.body } } }, (r, k) => { a.FS[k] = a.writeNote(r) });
fileKind('lists', n => a.listKey(n), (k, n) => { const r = a.getList(n); return { raw: r, out: { ...r } } }, r => a.putList(r));
fileKind('projects', n => `projects/${n}.md`, k => { const r = a.parseP(k); return { raw: r, out: canon.project(r) } }, r => a.putP(r));
expect('habits/links.json', json(Object.keys(a.HLINK)));
fileKind('habits', n => `habits/${n}.md`, k => { const r = a.parseH(k); return { raw: r, out: canon.habit(r) } }, r => a.putH(r));

// Three-way merge: cases.json holds base / mine / theirs; expected.json what merge3 makes of each.
{
  const cases = JSON.parse(read('merge', 'cases.json'));
  expect('merge/expected.json', json(cases.map(c => ({ name: c.name, result: a.merge3(c.base, c.mine, c.theirs) }))));
}

// Encryption. The vectors are made once with random keys (encryption uses a random IV, so they can't be remade
// identically); after that this only checks that app.js still opens them and derives the same keys and hashes.
{
  const file = join(ROOT, 'crypto', 'vectors.json');
  if (WRITE_CRYPTO || !existsSync(file)) {
    const password = 'correct horse battery staple', recoveryKey = 'ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789';
    const raw = crypto.getRandomValues(new Uint8Array(32));
    await a.setKey(raw);
    const acct = { name: 'Fixture', enc: true, iter: 600000, riter: 100000, created: '2026-01-01' };
    await a.accSeal(acct, password, recoveryKey);
    acct.kid = await a.keyId();
    a.setAccount(acct);
    const files = [
      ['tasks.md', '# Tasks\n\n- [ ] Buy milk\n'],
      ['notes/Café ☕ 2026-01-01.md', '---\ncreated: 2026-01-01\n---\nNon-ASCII text: ñ, ü, 漢字, 🙂\n'],
      ['journal/moods.md', ''],
    ];
    const att = new TextEncoder().encode('not really a JPEG, just bytes \u0000\u0001\u0002');
    const v = {
      about: 'Made by spec/tools/fixtures.mjs --write-crypto. Test keys only: never use them for real data.',
      password, recoveryKey, dataKey: a.u8b64(raw), keyId: acct.kid,
      account: a.accText(acct),
      files: [], cloudObjects: [],
      attachment: { plain: a.u8b64(att), disk: a.u8b64(await a.encBytes(att)) },
      cloudLogin: { email: ' Someone@Example.com ', password, verifier: await a.cloudPwV(password, ' Someone@Example.com ') },
    };
    for (const [name, plain] of files) {
      v.files.push({ name, plain, disk: await a.encText(plain) });
      v.cloudObjects.push({ name, plain, id: await a.cloudId(name), body: await a.encText(name + '\n' + plain) });
    }
    v.cloudObjects.push({ name: a.ACCK, id: await a.cloudId(a.ACCK) });
    writeFileSync(file, json(v));
    console.log('Made new encryption vectors in crypto/vectors.json');
  }
  const v = JSON.parse(readFileSync(file, 'utf8'));
  const fail = m => { failures++; console.error('✗ crypto: ' + m) };
  checked++;
  const acct = a.accParse(v.account);
  if (!acct) fail('account file does not parse');
  else {
    const byPw = await a.accKey(v.password, false, acct), byRec = await a.accKey(v.recoveryKey, true, acct);
    if (!byPw || a.u8b64(byPw) !== v.dataKey) fail('password does not unlock the data key');
    if (!byRec || a.u8b64(byRec) !== v.dataKey) fail('recovery key does not unlock the data key');
    if (await a.accKey('wrong password', false, acct)) fail('a wrong password unlocked the data key');
  }
  await a.setKey(a.b64u8(v.dataKey));
  if (await a.keyId() !== v.keyId) fail('key id differs');
  for (const f of v.files) if (await a.decText(f.disk) !== f.plain) fail(`${f.name} does not decrypt`);
  for (const o of v.cloudObjects) {
    if (await a.cloudId(o.name) !== o.id) fail(`cloud id of ${o.name} differs`);
    if (o.body && await a.decText(o.body) !== o.name + '\n' + o.plain) fail(`cloud object ${o.name} does not decrypt`);
  }
  if (a.u8b64(await a.decBytes(a.b64u8(v.attachment.disk))) !== v.attachment.plain) fail('attachment does not decrypt');
  if (await a.cloudPwV(v.cloudLogin.password, v.cloudLogin.email) !== v.cloudLogin.verifier) fail('cloud login verifier differs');
}

if (WRITE) console.log(`Wrote ${checked} expected files from app.js. Review the diff before committing.`);
else if (failures) { console.error(`\n${failures} of ${checked} fixtures no longer match app.js. If the change is deliberate, update spec/FORMATS.md, run with --write and make the Android app match.`); process.exit(1) }
else console.log(`✓ ${checked} fixtures match app.js`);
