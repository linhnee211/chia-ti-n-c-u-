// Máy chủ phòng chia tiền cầu lông. Không cần cài thêm thư viện nào (chỉ Node 18+).
// Chạy: node server.js   (mặc định cổng 3000)
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = +process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'rooms.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const MAX_BODY = 300 * 1024;
const ROOM_TTL = 45 * 24 * 3600 * 1000; // phòng không ai đụng tới 45 ngày thì tự xóa
const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

fs.mkdirSync(DATA_DIR, { recursive: true });
let rooms = {};
try { rooms = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch (e) { rooms = {}; }

// Lưu dữ liệu: nếu có UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN thì lưu lên Upstash Redis (miễn phí,
// dùng khi máy chủ không có ổ đĩa bền như Render gói free); không thì lưu vào file trong DATA_DIR.
const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL, REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN;
async function redis(cmd) {
  const r = await fetch(REDIS_URL, { method: 'POST', headers: { Authorization: 'Bearer ' + REDIS_TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify(cmd) });
  if (!r.ok) throw new Error('redis ' + r.status);
  return (await r.json()).result;
}
async function loadRemote() {
  if (!REDIS_URL) return;
  for (let i = 1; i <= 4; i++) {
    try { const v = await redis(['GET', 'bm_rooms']); if (v) rooms = JSON.parse(v); console.log('Đã nạp', Object.keys(rooms).length, 'phòng từ Upstash'); return; }
    catch (e) { console.error('Không nạp được Upstash (lần ' + i + '):', e.message); await new Promise(r => setTimeout(r, 1500 * i)); }
  }
  console.error('Dừng để tránh ghi đè dữ liệu bằng bản trống.'); process.exit(1);
}
let saveTimer = null;
async function flush() {
  const data = JSON.stringify(rooms);
  if (REDIS_URL) { try { await redis(['SET', 'bm_rooms', data]); } catch (e) { console.error('Không ghi được Upstash:', e.message); } return; }
  const tmp = DATA_FILE + '.tmp';
  try { fs.writeFileSync(tmp, data); fs.renameSync(tmp, DATA_FILE); } catch (e) { console.error('Không ghi được dữ liệu:', e.message); }
}
function persist() { clearTimeout(saveTimer); saveTimer = setTimeout(flush, 300); }
process.on('SIGTERM', async () => { clearTimeout(saveTimer); await flush(); process.exit(0); });

const hash = (secret, salt) => crypto.scryptSync(String(secret), salt, 32).toString('hex');
const eq = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const newCode = () => { let c; do { c = Array.from(crypto.randomBytes(6), b => CODE_CHARS[b % CODE_CHARS.length]).join(''); } while (rooms[c]); return c; };

// Chống dò mật khẩu: mỗi IP sai quá 8 lần trong 10 phút thì bị khóa tạm.
const fails = new Map();
const ipOf = req => (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
function blocked(ip) { const f = fails.get(ip); return f && f.n >= 8 && Date.now() - f.t < 600000; }
function fail(ip) { const f = fails.get(ip); if (!f || Date.now() - f.t > 600000) fails.set(ip, { n: 1, t: Date.now() }); else { f.n++; f.t = Date.now(); } }
setInterval(() => { const now = Date.now(); for (const [k, v] of fails) if (now - v.t > 600000) fails.delete(k); for (const c in rooms) if (now - rooms[c].touched > ROOM_TTL) { delete rooms[c]; persist(); } }, 3600000).unref();

const send = (res, code, obj) => { const b = JSON.stringify(obj); res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(b); };
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { reject(new Error('big')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { reject(new Error('json')); } });
    req.on('error', reject);
  });
}

// Xác định quyền: 'host' (có mã chủ phòng), 'viewer' (có mật khẩu xem) hoặc null.
function roleOf(room, req) {
  const hk = req.headers['x-host-key'], pw = req.headers['x-pass'];
  if (hk && eq(hash(hk, room.salt), room.hostHash)) return 'host';
  if (pw && eq(hash(pw, room.salt), room.passHash)) return 'viewer';
  return null;
}

async function api(req, res, url) {
  const ip = ipOf(req);
  const parts = url.pathname.split('/').filter(Boolean); // ['api','rooms',code]
  if (parts[1] !== 'rooms') return send(res, 404, { error: 'not_found' });

  if (req.method === 'POST' && parts.length === 2) {
    if (Object.keys(rooms).length > 5000) return send(res, 503, { error: 'full' });
    const b = await readBody(req);
    const name = String(b.name || '').trim().slice(0, 40) || 'Buổi cầu lông';
    const pass = String(b.pass || '');
    if (pass.length < 4 || pass.length > 40) return send(res, 400, { error: 'bad_pass', message: 'Mật khẩu từ 4 đến 40 ký tự.' });
    const code = newCode(), salt = crypto.randomBytes(16).toString('hex'), hostKey = crypto.randomBytes(12).toString('hex');
    rooms[code] = { name, salt, passHash: hash(pass, salt), hostHash: hash(hostKey, salt), version: 1, session: b.session || {}, hist: Array.isArray(b.hist) ? b.hist : [], created: Date.now(), touched: Date.now() };
    persist();
    return send(res, 200, { code, hostKey, version: 1 });
  }

  const code = String(parts[2] || '').toUpperCase();
  const room = rooms[code];
  if (blocked(ip)) return send(res, 429, { error: 'blocked', message: 'Thử sai quá nhiều lần, hãy đợi vài phút.' });
  if (!room) { fail(ip); return send(res, 404, { error: 'no_room', message: 'Không tìm thấy phòng.' }); }
  const role = roleOf(room, req);
  if (!role) { fail(ip); return send(res, 403, { error: 'bad_pass', message: 'Sai mật khẩu hoặc mã chủ phòng.' }); }

  if (req.method === 'GET') {
    room.touched = Date.now();
    const since = +url.searchParams.get('since') || 0;
    if (since === room.version) return send(res, 200, { unchanged: true, version: room.version, role });
    const out = { name: room.name, version: room.version, role, session: room.session };
    if (role === 'host') out.hist = room.hist; // sổ nợ chỉ chủ phòng mới thấy
    return send(res, 200, out);
  }
  if (role !== 'host') return send(res, 403, { error: 'read_only', message: 'Chỉ chủ phòng mới sửa được.' });

  if (req.method === 'PUT') {
    const b = await readBody(req);
    if (b.session && typeof b.session === 'object') room.session = b.session;
    if (Array.isArray(b.hist)) room.hist = b.hist.slice(0, 120);
    if (typeof b.name === 'string' && b.name.trim()) room.name = b.name.trim().slice(0, 40);
    if (typeof b.pass === 'string') {
      if (b.pass.length < 4 || b.pass.length > 40) return send(res, 400, { error: 'bad_pass', message: 'Mật khẩu từ 4 đến 40 ký tự.' });
      room.passHash = hash(b.pass, room.salt);
    }
    room.version++; room.touched = Date.now(); persist();
    return send(res, 200, { version: room.version });
  }
  if (req.method === 'DELETE') { delete rooms[code]; persist(); return send(res, 200, { ok: true }); }
  return send(res, 405, { error: 'method' });
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.json': 'application/json' };
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (url.pathname === '/healthz') return send(res, 200, { ok: true });
    let rel = url.pathname === '/' || url.pathname.startsWith('/r/') ? '/index.html' : url.pathname;
    const file = path.normalize(path.join(PUBLIC_DIR, rel));
    if (!file.startsWith(PUBLIC_DIR)) { res.writeHead(403); return res.end(); }
    fs.readFile(file, (err, buf) => {
      if (err) { res.writeHead(404); return res.end('Not found'); }
      res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
      res.end(buf);
    });
  } catch (e) {
    send(res, e.message === 'big' ? 413 : 400, { error: e.message });
  }
});
(async () => { await loadRemote(); server.listen(PORT, () => console.log('Chạy tại http://localhost:' + PORT)); })();
