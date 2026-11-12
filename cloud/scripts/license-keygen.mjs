// Creates the key pair that signs theme licenses (once). The private key stays on this computer in
// ~/.config/prodify-cloud/license-private.jwk and goes to Cloudflare as the LICENSE_KEY secret:
//   npx wrangler secret put LICENSE_KEY < ~/.config/prodify-cloud/license-private.jwk
// The public key printed at the end is the one the app checks licenses with (LIC_PUB in src/app.js).
// It also writes LICENSE_KEY into .dev.vars, so the local server (npm run dev) can sign test licenses.
import { webcrypto as crypto } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const dir = join(homedir(), '.config', 'prodify-cloud'), file = join(dir, 'license-private.jwk');
let priv;
if (existsSync(file)) {
  priv = JSON.parse(readFileSync(file, 'utf8'));
  console.log(`Using the existing key in ${file}`);
} else {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  priv = await crypto.subtle.exportKey('jwk', kp.privateKey);
  mkdirSync(dir, { recursive: true });
  writeFileSync(file, JSON.stringify(priv));
  chmodSync(file, 0o600);
  console.log(`New key saved to ${file} (only you can read it)`);
}
const dev = new URL('../.dev.vars', import.meta.url);
const vars = existsSync(dev) ? readFileSync(dev, 'utf8').split('\n').filter((l) => l && !l.startsWith('LICENSE_KEY=')) : [];
writeFileSync(dev, [...vars, `LICENSE_KEY=${JSON.stringify(priv)}`].join('\n') + '\n');
const { kty, crv, x, y } = priv;
console.log('\nPublic key for the app (LIC_PUB):\n' + JSON.stringify({ kty, crv, x, y }));
