// Publishes a release for the website's Download buttons and the app's updater: uploads the files to R2 and makes
// it the latest. The .deb and .exe are signed with the update key (~/.config/prodify-cloud/updater.key, made with
// `npx tauri signer generate`); the app only installs updates with that signature. Release notes: PRODIFY_NOTES.
//   npm run release -- 1.18.3 path/to/Prodify_1.18.3_amd64.deb path/to/Prodify_1.18.3_x64-setup.exe path/to/Prodify_1.18.3_arm64.apk
import { execFileSync } from 'node:child_process';
import { statSync, writeFileSync, mkdtempSync, readFileSync, existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { basename, join } from 'node:path';
import { tmpdir } from 'node:os';

const [version, ...files] = process.argv.slice(2);
if (!/^\d+\.\d+\.\d+$/.test(version || '') || !files.length) {
  console.error('Usage: npm run release -- <version> <file> [file…]');
  process.exit(1);
}
const kind = (n) => (/\.deb$/.test(n) ? 'linux' : /\.exe$/.test(n) ? 'windows' : /\.apk$/.test(n) ? 'android' : 'other');
const put = (key, file, type) =>
  execFileSync('npx', ['wrangler', 'r2', 'object', 'put', `prodify-cloud/${key}`, '--file', file, '--content-type', type, '--remote'], { stdio: 'inherit' });

const KEY = join(homedir(), '.config', 'prodify-cloud', 'updater.key'), root = fileURLToPath(new URL('../../', import.meta.url));
const sign = (f) => {
  if (!existsSync(KEY)) { console.warn(`No update key at ${KEY}: ${basename(f)} won't be offered as an in-app update.`); return undefined; }
  execFileSync('npx', ['tauri', 'signer', 'sign', '-f', KEY, '-p', '', f], { cwd: root, stdio: ['ignore', 'ignore', 'inherit'] });
  return readFileSync(f + '.sig', 'utf8').trim();
};
const list = [];
for (const f of files) {
  const name = basename(f), platform = kind(name);
  const sig = platform === 'linux' || platform === 'windows' ? sign(f) : undefined;
  put(`releases/${version}/${name}`, f, 'application/octet-stream');
  list.push({ name, size: statSync(f).size, platform, ...(sig ? { sig } : {}) });
}
// latest.json goes last, so the site only points at files that are already there.
const tmp = join(mkdtempSync(join(tmpdir(), 'prodify-release-')), 'latest.json');
writeFileSync(tmp, JSON.stringify({ version, date: new Date().toISOString().slice(0, 10), ...(process.env.PRODIFY_NOTES ? { notes: process.env.PRODIFY_NOTES } : {}), files: list }, null, 2));
put('releases/latest.json', tmp, 'application/json');
console.log(`Prodify ${version} is now the latest download (${list.map((x) => x.platform).join(', ')}).`);
