// The only door into a self-hosted Prodify Cloud. Wrangler's local runtime listens on 127.0.0.1 inside the container
// and also answers debugging routes under /cdn-cgi/ (a database and storage explorer); this gate forwards everything
// else from the outside port, so those routes are never reachable from the network.
import http from 'node:http';

const PORT = +process.env.PORT || 8787, INNER = +process.env.INNER_PORT || 8788;
const blocked = (url) => {
  let p = String(url || '/').split('?')[0];
  try { p = decodeURIComponent(p); } catch (e) { return true; }
  p = p.replace(/\\/g, '/').replace(/\/{2,}/g, '/').toLowerCase();
  return p.startsWith('/cdn-cgi');
};

http.createServer((req, res) => {
  if (blocked(req.url)) { res.writeHead(404, { 'content-type': 'text/plain' }); res.end('Not found'); return; }
  const up = http.request({ host: '127.0.0.1', port: INNER, method: req.method, path: req.url, headers: req.headers }, (r) => {
    res.writeHead(r.statusCode || 502, r.headers);
    r.pipe(res);
  });
  up.on('error', () => { if (!res.headersSent) res.writeHead(503, { 'content-type': 'text/plain', 'retry-after': '5' }); res.end('Prodify Cloud is starting. Try again in a few seconds.'); });
  req.pipe(up);
}).listen(PORT, '0.0.0.0', () => console.log(`Prodify Cloud: open on port ${PORT}.`));
