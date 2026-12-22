'use strict';
const http = require('http'), fs = require('fs'), path = require('path');
const { normalize, FORMAT, hmac, hashCode, loadCodes, crypto } = require('./lib');

const PORT = +process.env.PORT || 3000;
const SESSION_MS = (+process.env.SESSION_HOURS || 8) * 3600e3;
const MAX_FAILS = 5, WINDOW_MS = 5 * 60e3;
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const PUBLIC = path.join(__dirname, 'public');
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

// ---------- code check ----------
function verify(raw) {
  const n = normalize(raw);
  if (!FORMAT.test(n)) return { status: 'format' };
  const h = Buffer.from(hashCode(n), 'hex');
  let hit = null;
  for (const c of loadCodes()) {                       // compare against every code, constant-time
    const b = Buffer.from(c.hash, 'hex');
    if (b.length === h.length && crypto.timingSafeEqual(b, h)) hit = c;
  }
  if (!hit || hit.revoked) return { status: 'invalid' };
  if (hit.expiresAt && Date.parse(hit.expiresAt) < Date.now()) return { status: 'expired' };
  return { status: 'ok', code: hit };
}

// ---------- sessions (signed cookie, no server state) ----------
const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const sign = p => hmac('session', p).toString('base64url');
function makeToken(code) { const p = b64({ id: code.id, exp: Date.now() + SESSION_MS }); return p + '.' + sign(p); }
function readCookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('='); if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return '';
}
function getSession(req) {
  const [p, s] = readCookie(req, 'sid').split('.');
  if (!p || !s) return null;
  const a = Buffer.from(s), b = Buffer.from(sign(p));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let data; try { data = JSON.parse(Buffer.from(p, 'base64url').toString()); } catch { return null; }
  if (!data.exp || data.exp < Date.now()) return null;
  const code = loadCodes().find(c => c.id === data.id);   // deleting or revoking a code ends its sessions
  if (!code || code.revoked || (code.expiresAt && Date.parse(code.expiresAt) < Date.now())) return null;
  return { code, exp: data.exp };
}
function cookie(req, value, maxAge) {
  const secure = req.headers['x-forwarded-proto'] === 'https' || process.env.COOKIE_SECURE === '1';
  return `sid=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
}

// ---------- rate limit: 5 wrong codes per 5 minutes per address ----------
const fails = new Map();
const ipOf = req => (TRUST_PROXY && req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress;
const waitSeconds = ip => { const f = fails.get(ip); return f && f.reset > Date.now() && f.n >= MAX_FAILS ? Math.ceil((f.reset - Date.now()) / 1000) : 0; };
function addFail(ip) { let f = fails.get(ip); if (!f || f.reset < Date.now()) { f = { n: 0, reset: Date.now() + WINDOW_MS }; fails.set(ip, f); } f.n++; }
setInterval(() => { for (const [k, v] of fails) if (v.reset < Date.now()) fails.delete(k); }, 60e3).unref();

// ---------- helpers ----------
const SEC = {
  'Content-Security-Policy': "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY'
};
function send(res, status, body, headers = {}) { res.writeHead(status, { ...SEC, ...headers }); res.end(body); }
const json = (res, status, obj, h = {}) => send(res, status, JSON.stringify(obj), { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...h });
const redirect = (res, to) => send(res, 302, '', { Location: to, 'Cache-Control': 'no-store' });
function readBody(req) {
  return new Promise((ok, no) => {
    let s = ''; req.on('data', d => { s += d; if (s.length > 2048) { no(new Error('big')); req.destroy(); } });
    req.on('end', () => { try { ok(JSON.parse(s || '{}')); } catch (e) { no(e); } });
  });
}
const MSG = {
  invalid: 'That code isn’t valid. Check it and try again.',
  expired: 'This code has expired. Please request a new one.',
  format: 'Enter the 8-character code, like ABCD-EFGH.'
};

// ---------- routes ----------
async function handle(req, res) {
  const p = new URL(req.url, 'http://x').pathname;

  if (req.method === 'POST' && p === '/api/verify') {
    if (!/application\/json/.test(req.headers['content-type'] || '')) return json(res, 415, { message: 'Unsupported request.' });
    const ip = ipOf(req), wait = waitSeconds(ip);
    if (wait) return json(res, 429, { message: `Too many attempts. Try again in ${wait} seconds.`, retryAfter: wait }, { 'Retry-After': String(wait) });
    let body; try { body = await readBody(req); } catch { return json(res, 400, { message: MSG.format }); }
    const r = verify(body.code);
    if (r.status === 'ok') {
      fails.delete(ip);
      return json(res, 200, { ok: true, redirect: '/dashboard' }, { 'Set-Cookie': cookie(req, makeToken(r.code), SESSION_MS / 1000) });
    }
    if (r.status !== 'format') addFail(ip);
    return json(res, r.status === 'expired' ? 410 : r.status === 'format' ? 400 : 401, { ok: false, reason: r.status, message: MSG[r.status] });
  }
  if (req.method === 'POST' && p === '/api/logout') return json(res, 200, { ok: true }, { 'Set-Cookie': cookie(req, '', 0) });
  if (req.method === 'GET' && p === '/api/session') {
    const s = getSession(req);
    return s ? json(res, 200, { label: s.code.label || 'Guest', expiresAt: new Date(s.exp).toISOString() }) : json(res, 401, { message: 'Not signed in.' });
  }
  if (req.method === 'GET' && p === '/dashboard') {
    if (!getSession(req)) return redirect(res, '/');
    return send(res, 200, fs.readFileSync(path.join(__dirname, 'views', 'dashboard.html')), { 'Content-Type': MIME['.html'], 'Cache-Control': 'no-store' });
  }
  if (req.method === 'GET' && (p === '/' || p === '/index.html') && getSession(req)) return redirect(res, '/dashboard');

  if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { message: 'Method not allowed.' });
  const file = path.normalize(path.join(PUBLIC, p === '/' ? 'index.html' : p));
  if (!file.startsWith(PUBLIC + path.sep) || path.basename(file).startsWith('.') || !fs.existsSync(file) || !fs.statSync(file).isFile())
    return send(res, 404, 'Not found', { 'Content-Type': 'text/plain' });
  send(res, 200, fs.readFileSync(file), { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
}

http.createServer((req, res) => handle(req, res).catch(e => { console.error(e); json(res, 500, { message: 'Server error. Please try again.' }); }))
  .listen(PORT, () => console.log(`Access portal running at http://localhost:${PORT}`));
