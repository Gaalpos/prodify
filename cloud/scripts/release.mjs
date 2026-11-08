// Publishes a release for the website's Download buttons: uploads the files to R2 and makes it the latest.
//   npm run release -- 1.18.3 path/to/Prodify_1.18.3_amd64.deb path/to/Prodify_1.18.3_x64-setup.exe path/to/Prodify_1.18.3_arm64.apk
import { execFileSync } from 'node:child_process';
import { statSync, writeFileSync, mkdtempSync } from 'node:fs';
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

const list = [];
for (const f of files) {
  const name = basename(f);
  put(`releases/${version}/${name}`, f, 'application/octet-stream');
  list.push({ name, size: statSync(f).size, platform: kind(name) });
}
// latest.json goes last, so the site only points at files that are already there.
const tmp = join(mkdtempSync(join(tmpdir(), 'prodify-release-')), 'latest.json');
writeFileSync(tmp, JSON.stringify({ version, date: new Date().toISOString().slice(0, 10), files: list }, null, 2));
put('releases/latest.json', tmp, 'application/json');
console.log(`Prodify ${version} is now the latest download (${list.map((x) => x.platform).join(', ')}).`);
