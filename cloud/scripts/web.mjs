// Copies the app (../src) into web/app/, the web app the worker serves at /app/, with its version stamped in, and the
// feedback admin page (admin/) into web/admin/. With --if-missing it leaves an existing web app alone, so deploying a
// server fix doesn't also publish app changes; the admin page is always refreshed.
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const src = here('../../src/'), out = here('../web/app/');
const admin = () => { rmSync(here('../web/admin/'), { recursive: true, force: true }); cpSync(here('../admin/'), here('../web/admin/'), { recursive: true }) };
if (process.argv.includes('--if-missing') && existsSync(out + 'index.html')) {
  admin();
  console.log('Keeping the web app already in cloud/web/app/ (npm run deploy:web refreshes it). Admin page updated.');
  process.exit(0);
}
rmSync(here('../web/'), { recursive: true, force: true });
cpSync(src, out, { recursive: true });
const version = JSON.parse(readFileSync(here('../../package.json'), 'utf8')).version;
// The app shows this version at the bottom of Settings (the desktop app reads its own).
const page = out + 'index.html';
writeFileSync(page, readFileSync(page, 'utf8').replace('<head>', `<head>\n<script>window.PRODIFY_VERSION=${JSON.stringify(version)}</script>`));
admin();
console.log(`Web app ${version} ready in cloud/web/app/, admin page in cloud/web/admin/`);
