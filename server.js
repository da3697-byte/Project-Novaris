// Run: node server.js   then open http://localhost:3000   (Node 18+, nothing to install)
const http = require('http'), https = require('https'), fs = require('fs'), path = require('path');
const dns = require('dns'), net = require('net'), zlib = require('zlib');

// Stops the proxy being used to reach your own computer or local network
const blocked = new net.BlockList();
for (const [ip, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16], ['224.0.0.0', 3]]) blocked.addSubnet(ip, bits);
const isPublic = ip => net.isIPv4(ip) ? !blocked.check(ip) : /^[23][0-9a-f]{3}:/i.test(ip);

function lookup(host, opts, cb) {
  dns.lookup(host, { ...opts, all: true }, (err, list) => {
    if (!err && !list.every(a => isPublic(a.address))) err = new Error('private address blocked');
    if (err) return cb(err);
    opts.all ? cb(null, list) : cb(null, list[0].address, list[0].family);
  });
}

// Turn a link into one that goes back through the proxy
function wrap(ref, base) {
  if (ref.startsWith('#')) return ref;
  try {
    const u = new URL(ref.replace(/&amp;/g, '&'), base);
    if (!/^https?:$/.test(u.protocol)) return ref;
    const hash = u.hash;
    u.hash = '';
    return '/proxy?url=' + encodeURIComponent(u.href).replace(/'/g, '%27') + hash;
  } catch { return ref; }
}

const fixCss = (css, base) => css
  .replace(/url\(\s*(["']?)(.*?)\1\s*\)/gi, (m, q, ref) => wrap(ref, base) === ref ? m : `url("${wrap(ref, base)}")`)
  .replace(/@import\s+(["'])(.*?)\1/gi, (m, q, ref) => `@import "${wrap(ref, base)}"`);

function fixHtml(html, url) {
  const tag = /<base\s[^>]*href=["']([^"']+)["']/i.exec(html);
  const base = tag ? new URL(tag[1], url).href : url.href;
  html = html
    .replace(/<base\s[^>]*>|<meta\s[^>]*http-equiv=["']?content-security-policy[^>]*>/gi, '')
    .replace(/\s(?:srcset|integrity|target)\s*=\s*(["']).*?\1/gi, '')
    .replace(/(\s(?:src|href|action|poster)\s*=\s*)(["'])(.*?)\2/gi, (m, a, q, ref) => a + q + wrap(ref, base) + q)
    .replace(/(<style[^>]*>)([\s\S]*?)(<\/style>)/gi, (m, a, css, b) => a + fixCss(css, base) + b);

  // Runs inside the proxied page: reports the address, handles search forms and script-made links
  const script = `<script>(() => {
    const PAGE = ${JSON.stringify(url.href).replace(/</g, '\\u003c')};
    const go = u => location.href = '/proxy?url=' + encodeURIComponent(u);
    const tell = () => parent.postMessage({ proxyUrl: PAGE }, '*');
    tell(); addEventListener('pageshow', tell);
    addEventListener('click', e => {
      const a = e.target.closest && e.target.closest('a[href]');
      const h = a && a.getAttribute('href');
      if (!h || e.defaultPrevented || h.startsWith('#') || h.startsWith('/proxy?')) return;
      const u = new URL(h, PAGE);
      if (u.protocol.startsWith('http')) { e.preventDefault(); go(u.href); }
    });
    addEventListener('submit', e => {
      const f = e.target;
      if (e.defaultPrevented || (f.getAttribute('method') || 'get').toLowerCase() !== 'get') return;
      e.preventDefault();
      const action = new URL(f.getAttribute('action') || location.href, location.href);
      const u = new URL(action.searchParams.get('url') || PAGE);
      u.search = new URLSearchParams(new FormData(f));
      go(u.href);
    });
  })()</script>`;
  const head = /<head(\s[^>]*)?>/i;
  return head.test(html) ? html.replace(head, m => m + script) : script + html;
}

const server = http.createServer((req, res) => {
  const send = (code, type, body) => { res.writeHead(code, { 'content-type': type }); res.end(body); };
  const fail = (code, msg) => send(code, 'text/plain; charset=utf-8', 'Proxy error: ' + msg);
  try {
    const here = new URL(req.url, 'http://x');
    if (req.method !== 'GET') return fail(405, 'logins and posted forms are not supported');
    if (here.pathname === '/') return send(200, 'text/html; charset=utf-8', fs.readFileSync(path.join(__dirname, 'index.html')));
    if (here.pathname === '/ping') return send(200, 'text/plain', 'ok');
    if (here.pathname !== '/proxy') return fail(404, 'not found');

    const url = new URL(here.searchParams.get('url'));
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (!/^https?:$/.test(url.protocol) || (net.isIP(host) && !isPublic(host))) return fail(403, 'address not allowed');

    const headers = { 'accept-encoding': 'identity' };
    for (const h of ['user-agent', 'accept', 'accept-language']) if (req.headers[h]) headers[h] = req.headers[h];

    const out = (url.protocol === 'https:' ? https : http).get(url, { headers, lookup }, up => {
      if (up.statusCode >= 300 && up.statusCode < 400 && up.headers.location) {
        up.resume();
        res.writeHead(302, { location: wrap(up.headers.location, url) });
        return res.end();
      }
      const type = up.headers['content-type'] || 'application/octet-stream';
      const body = up.headers['content-encoding'] === 'gzip' ? up.pipe(zlib.createGunzip()) : up;
      const isHtml = type.includes('text/html'), isCss = type.includes('text/css');
      res.writeHead(up.statusCode, {
        'content-type': isHtml || isCss ? type.split(';')[0] + '; charset=utf-8' : type,
        // Keeps proxied pages isolated from the proxy, even outside the frame
        'content-security-policy': 'sandbox allow-scripts allow-forms allow-popups',
        'access-control-allow-origin': '*'
      });
      if (!isHtml && !isCss) return body.pipe(res);

      const chunks = [];
      body.on('data', c => chunks.push(c)).on('error', () => res.end()).on('end', () => {
        const data = Buffer.concat(chunks);
        let text;
        try { text = new TextDecoder(/charset=["']?([\w-]+)/i.exec(type)?.[1] || 'utf-8').decode(data); }
        catch { text = data.toString(); }
        res.end(isHtml ? fixHtml(text, url) : fixCss(text, url.href));
      });
    });
    out.setTimeout(15000, () => out.destroy(new Error('the site took too long')));
    out.on('error', e => res.headersSent ? res.end() : fail(502, e.message));
  } catch { fail(400, 'enter a valid web address'); }
});

process.on('uncaughtException', e => console.error(e.message));
const PORT = process.env.PORT || 3000, HOST = process.env.HOST || '127.0.0.1';
server.listen(PORT, HOST, () => console.log(`Proxy running at http://localhost:${PORT}`));
