// LocalNet server: HTTP API + WebSocket (мгновенные сообщения) + загрузка голосовых и кружков.
// Запуск: npm install && npm start
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const MAX_MB = process.env.MAX_UPLOAD_MB === undefined ? 2048 : +process.env.MAX_UPLOAD_MB; // 0 = без лимита
fs.mkdirSync(path.join(DIR, 'files'), { recursive: true });

/* ---------- хранилище: один JSON-файл (для старта; потом можно заменить на Postgres) ---------- */
const DBF = path.join(DIR, 'db.json');
let db = { users: {}, tokens: {}, msgs: [], files: {}, reads: {} };
try { db = { ...db, ...JSON.parse(fs.readFileSync(DBF, 'utf8')) }; } catch (e) {}
let timer = 0;
const save = () => {
  if (timer) return;
  timer = setTimeout(() => { timer = 0; const t = DBF + '.tmp'; fs.writeFileSync(t, JSON.stringify(db)); fs.renameSync(t, DBF); }, 500);
};

/* ---------- утилиты ---------- */
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Allow-Methods': 'GET,POST,PUT,OPTIONS' };
const E = (s, m) => ({ s, m });
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const clean = (s, n) => String(s || '').trim().slice(0, n);
const NICK = /^[a-z0-9_]{3,20}$/i;
const phoneN = s => { let d = String(s || '').replace(/\D/g, ''); if (d.length == 11 && d[0] == '8') d = '7' + d.slice(1); return d.length >= 7 && d.length <= 15 ? '+' + d : ''; };
const pub = (u, withPhone) => ({ id: u.id, nick: u.nick, name: u.name, about: u.about, emoji: u.emoji, ...(withPhone ? { phone: u.phone } : {}) });
const own = u => ({ ...pub(u, 1), byPhone: u.byPhone !== false });
const byNick = n => Object.values(db.users).find(u => u.nick.toLowerCase() == String(n).toLowerCase());
const byPhone = p => p && Object.values(db.users).find(u => u.phone == p);
const scrypt = (p, salt) => new Promise((ok, no) => crypto.scrypt(String(p), salt, 32, (e, k) => e ? no(e) : ok(k.toString('hex'))));
const send = (res, s, o) => { res.writeHead(s, { 'Content-Type': 'application/json; charset=utf-8', ...CORS }); res.end(JSON.stringify(o)); };
const body = req => new Promise((ok, no) => {
  let b = '', n = 0;
  req.on('data', c => { n += c.length; if (n > 65536) { no(E(413, 'Слишком большой запрос')); req.destroy(); } else b += c; });
  req.on('end', () => { try { ok(JSON.parse(b || '{}')); } catch (e) { no(E(400, 'Неверный JSON')); } });
});

/* ---------- сессии ---------- */
const newTok = uid => { const t = crypto.randomBytes(32).toString('hex'); db.tokens[sha(t)] = { uid, t: Date.now() }; save(); return t; };
const userByTok = t => { const r = db.tokens[sha(String(t))]; return r && Date.now() - r.t < 90 * 864e5 ? db.users[r.uid] : null; };
const authed = req => { const m = /^Bearer (\w+)$/.exec(req.headers.authorization || ''); return m && userByTok(m[1]); };
const fails = {};

/* ---------- WebSocket ---------- */
const socks = new Map();
const push = (uid, o) => (socks.get(uid) || []).forEach(s => s.readyState == 1 && s.send(JSON.stringify(o)));

/* ---------- методы API ---------- */
async function register(b) {
  const nick = clean(b.nick, 20), name = clean(b.name, 40) || nick, phone = phoneN(b.phone);
  if (!NICK.test(nick)) throw E(400, 'Ник: 3–20 символов, латиница, цифры и _');
  if (String(b.password || '').length < 6) throw E(400, 'Пароль не короче 6 символов');
  if (byNick(nick)) throw E(409, 'Этот ник занят');
  if (b.phone && !phone) throw E(400, 'Неверный номер телефона');
  if (phone && byPhone(phone)) throw E(409, 'Этот номер уже привязан к другому аккаунту');
  const id = crypto.randomUUID(), salt = crypto.randomBytes(16).toString('hex');
  const u = db.users[id] = { id, nick, name, phone, about: '', emoji: '🙂', byPhone: true, salt, pw: await scrypt(b.password, salt), t: Date.now() };
  return { token: newTok(id), me: own(u) };
}
async function login(b, ip) {
  const k = ip + '|' + String(b.nick).toLowerCase();
  if ((fails[k] || 0) >= 10) throw E(429, 'Слишком много попыток. Подождите 10 минут');
  const u = byNick(b.nick || '');
  const ok = u && crypto.timingSafeEqual(Buffer.from(await scrypt(b.password || '', u.salt), 'hex'), Buffer.from(u.pw, 'hex'));
  if (!ok) { fails[k] = (fails[k] || 0) + 1; setTimeout(() => fails[k]--, 6e5); throw E(401, 'Неверный ник или пароль'); }
  return { token: newTok(u.id), me: own(u) };
}
function updateMe(u, b) {
  const nick = clean(b.nick, 20) || u.nick, phone = b.phone === undefined ? u.phone : phoneN(b.phone);
  if (!NICK.test(nick)) throw E(400, 'Ник: 3–20 символов, латиница, цифры и _');
  const n = byNick(nick); if (n && n.id != u.id) throw E(409, 'Этот ник занят');
  if (b.phone && !phone) throw E(400, 'Неверный номер телефона');
  const p = byPhone(phone); if (phone && p && p.id != u.id) throw E(409, 'Этот номер уже привязан к другому аккаунту');
  Object.assign(u, { nick, phone, name: clean(b.name, 40) || u.name, about: clean(b.about, 120), emoji: clean(b.emoji, 8) || u.emoji, byPhone: b.byPhone !== false });
  save(); return { me: own(u) };
}
function search(u, q) {
  q = clean(q, 40);
  const ph = /^[+\d\s()-]{6,}$/.test(q) ? phoneN(q) : '';
  const x = ph && byPhone(ph);
  if (x && x.byPhone !== false && x.id != u.id) return { users: [pub(x, 1)] };
  const n = q.replace(/^@/, '').toLowerCase();
  if (n.length < 2) return { users: [] };
  return { users: Object.values(db.users).filter(v => v.id != u.id && v.nick.toLowerCase().startsWith(n)).slice(0, 20).map(v => pub(v)) };
}
function chats(u) {
  const m = new Map(), rd = db.reads[u.id] || {};
  for (const x of db.msgs) {
    if ((x.from != u.id && x.to != u.id) || (x.hid || []).includes(u.id)) continue;
    const p = x.from == u.id ? x.to : x.from, c = m.get(p) || { last: null, unread: 0 };
    c.last = view(x); if (x.to == u.id && x.from != u.id && x.t > (rd[p] || 0)) c.unread++;
    m.set(p, c);
  }
  return { chats: [...m].map(([p, c]) => ({ ...c, peer: pub(db.users[p], 1) })).sort((a, b) => b.last.t - a.last.t) };
}
function messages(u, peer) {
  if (!db.users[peer]) throw E(404, 'Пользователь не найден');
  return { messages: db.msgs.filter(x => ((x.from == u.id && x.to == peer) || (x.from == peer && x.to == u.id)) && !(x.hid || []).includes(u.id)).slice(-300).map(view), peerRead: (db.reads[peer] || {})[u.id] || 0 };
}
const view = x => { const { hid, ...r } = x; return r; };
const find = (u, id) => { const x = db.msgs.find(m => m.id == id); return x && (x.from == u.id || x.to == u.id) && !(x.hid || []).includes(u.id) ? x : null; };
const upd = x => { push(x.to, { t: 'upd', m: view(x) }); if (x.to != x.from) push(x.from, { t: 'upd', m: view(x) }); };
function sendMsg(u, b) {
  const to = db.users[b.to]; if (!to) throw E(404, 'Получатель не найден');
  let m;
  if (b.src) { // пересылка: копия сообщения с пометкой «Переслано от»
    const s = find(u, b.src); if (!s || s.type == 'sys') throw E(404, 'Сообщение не найдено');
    m = { id: crypto.randomUUID(), from: u.id, to: to.id, t: Date.now(), type: s.type, fwd: s.fwd || db.users[s.from].name };
    ['text', 'media', 'vk'].forEach(k => { if (s[k]) m[k] = s[k]; });
  } else {
    const type = b.type; if (!['text', 'audio', 'circle', 'sys'].includes(type)) throw E(400, 'Неверный тип');
    m = { id: crypto.randomUUID(), from: u.id, to: to.id, t: Date.now(), type };
    if (type == 'text' || type == 'sys') {
      m.text = clean(b.text, 4000); if (!m.text) throw E(400, 'Пустое сообщение');
      if (b.vk && /^-?\d+_\d+$/.test(b.vk)) m.vk = b.vk;
    } else {
      const f = db.files[b.media]; if (!f || f.uid != u.id) throw E(400, 'Файл не найден');
      m.media = b.media;
    }
    if (b.reply) { // ответ на сообщение из этого же чата
      const q = find(u, b.reply);
      if (q && ((q.from == u.id && q.to == to.id) || (q.from == to.id && q.to == u.id))) m.reply = { id: q.id, from: q.from, type: q.type, text: String(q.text || '').slice(0, 80) };
    }
  }
  db.msgs.push(m); save();
  push(to.id, { t: 'msg', m: view(m) }); if (to.id != u.id) push(u.id, { t: 'msg', m: view(m) });
  return { m: view(m) };
}
function delMsg(u, b) {
  const x = find(u, b.id); if (!x) throw E(404, 'Сообщение не найдено');
  if (b.all) { // у всех: только автор
    if (x.from != u.id) throw E(403, 'Удалить у всех можно только своё сообщение');
    db.msgs.splice(db.msgs.indexOf(x), 1); save();
    push(x.to, { t: 'del', id: x.id }); if (x.to != x.from) push(x.from, { t: 'del', id: x.id });
  } else { (x.hid = x.hid || []).push(u.id); save(); push(u.id, { t: 'del', id: x.id }); }
  return { ok: 1 };
}
function editMsg(u, b) {
  const x = find(u, b.id); if (!x || x.from != u.id || x.type != 'text') throw E(403, 'Изменить можно только своё текстовое сообщение');
  const t = clean(b.text, 4000); if (!t) throw E(400, 'Пустое сообщение');
  x.text = t; x.edited = Date.now(); save(); upd(x); return { m: view(x) };
}
function reactMsg(u, b) {
  const x = find(u, b.id); if (!x) throw E(404, 'Сообщение не найдено');
  const e = clean(b.emoji, 8); x.react = x.react || {};
  if (!e || x.react[u.id] == e) delete x.react[u.id]; else x.react[u.id] = e;
  save(); upd(x); return { m: view(x) };
}
function clearChat(u, b) {
  db.msgs.forEach(x => { if (((x.from == u.id && x.to == b.peer) || (x.from == b.peer && x.to == u.id)) && !(x.hid || []).includes(u.id)) (x.hid = x.hid || []).push(u.id); });
  save(); return { ok: 1 };
}

/* ---------- файлы (голосовые и кружки, без ограничения длины) ---------- */
function upload(req, res, u) {
  const mime = String(req.headers['content-type'] || '').split(';')[0].trim();
  if (!/^(audio|video)\/[\w.+-]+$/.test(mime)) throw E(415, 'Только аудио и видео');
  const id = crypto.randomBytes(16).toString('hex'), f = path.join(DIR, 'files', id), out = fs.createWriteStream(f);
  let n = 0, dead = 0;
  const drop = () => { if (dead) return; dead = 1; out.destroy(); fs.unlink(f, () => {}); };
  req.on('data', c => { n += c.length; if (MAX_MB && n > MAX_MB * 1048576) { drop(); send(res, 413, { error: 'Файл слишком большой' }); req.destroy(); } });
  req.on('aborted', drop);
  out.on('error', () => { drop(); if (!res.headersSent) send(res, 500, { error: 'Ошибка записи' }); });
  out.on('finish', () => { if (dead) return; db.files[id] = { uid: u.id, mime, size: n, t: Date.now() }; save(); send(res, 200, { id }); });
  req.pipe(out);
}
function serveFile(req, res, id) {
  const meta = /^[a-f0-9]{32}$/.test(id) && db.files[id];
  if (!meta) return send(res, 404, { error: 'Нет файла' });
  const f = path.join(DIR, 'files', id), size = fs.statSync(f).size, r = /bytes=(\d*)-(\d*)/.exec(req.headers.range || '');
  let a = 0, b = size - 1, code = 200;
  if (r) { code = 206; if (r[1] === '') a = Math.max(0, size - +r[2]); else { a = +r[1]; if (r[2] !== '') b = Math.min(+r[2], b); } }
  if (a > b || a >= size) { res.writeHead(416, { 'Content-Range': 'bytes */' + size, ...CORS }); return res.end(); }
  res.writeHead(code, { 'Content-Type': meta.mime, 'Accept-Ranges': 'bytes', 'Content-Length': b - a + 1, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'private, max-age=31536000', ...(code == 206 ? { 'Content-Range': `bytes ${a}-${b}/${size}` } : {}), ...CORS });
  fs.createReadStream(f, { start: a, end: b }).pipe(res);
}

/* ---------- HTTP ---------- */
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x'), p = url.pathname, M = req.method;
    const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    if (M == 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
    if (p == '/' || p == '/index.html') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); const f = [path.join(__dirname, 'public', 'index.html'), path.join(__dirname, 'index.html')].find(fs.existsSync); if (!f) throw E(404, 'index.html не найден'); return fs.createReadStream(f).pipe(res); }
    if (p.startsWith('/files/')) return serveFile(req, res, p.slice(7));
    if (M == 'POST' && p == '/api/register') return send(res, 200, await register(await body(req)));
    if (M == 'POST' && p == '/api/login') return send(res, 200, await login(await body(req), ip));
    const u = authed(req); if (!u) throw E(401, 'Требуется вход');
    if (M == 'GET' && p == '/api/me') return send(res, 200, { me: own(u) });
    if (M == 'PUT' && p == '/api/me') return send(res, 200, updateMe(u, await body(req)));
    if (M == 'GET' && p == '/api/search') return send(res, 200, search(u, url.searchParams.get('q')));
    if (M == 'GET' && p == '/api/chats') return send(res, 200, chats(u));
    if (M == 'GET' && p == '/api/messages') return send(res, 200, messages(u, url.searchParams.get('peer')));
    if (M == 'POST' && p == '/api/send') return send(res, 200, sendMsg(u, await body(req)));
    if (M == 'POST' && p == '/api/read') { const b = await body(req); (db.reads[u.id] = db.reads[u.id] || {})[b.peer] = Date.now(); save(); if (db.users[b.peer]) push(b.peer, { t: 'read', from: u.id, at: Date.now() }); return send(res, 200, { ok: 1 }); }
    if (M == 'POST' && p == '/api/delete') return send(res, 200, delMsg(u, await body(req)));
    if (M == 'PUT' && p == '/api/edit') return send(res, 200, editMsg(u, await body(req)));
    if (M == 'POST' && p == '/api/react') return send(res, 200, reactMsg(u, await body(req)));
    if (M == 'POST' && p == '/api/clear') return send(res, 200, clearChat(u, await body(req)));
    if (M == 'POST' && p == '/api/upload') return upload(req, res, u);
    throw E(404, 'Не найдено');
  } catch (e) {
    if (!res.headersSent) send(res, e.s || 500, { error: e.m || 'Ошибка сервера' });
    if (!e.s) console.error(e);
  }
});

const wss = new WebSocketServer({ noServer: true, maxPayload: 4096 });
server.on('upgrade', (req, sock, head) => {
  if (req.url != '/ws') return sock.destroy();
  wss.handleUpgrade(req, sock, head, w => {
    let uid = null; w.isAlive = true;
    const t = setTimeout(() => w.close(), 10000);
    w.on('pong', () => { w.isAlive = true; });
    w.on('message', d => {
      if (uid) { try { const x = JSON.parse(d); if (x.t == 'typ' && db.users[x.to]) push(x.to, { t: 'typ', from: uid }); } catch (e) {} return; }
      try {
        const x = JSON.parse(d), u = x.t == 'auth' && userByTok(x.token);
        if (!u) { w.send(JSON.stringify({ t: 'bad' })); return w.close(); }
        uid = u.id; clearTimeout(t);
        if (!socks.has(uid)) socks.set(uid, new Set());
        socks.get(uid).add(w); w.send(JSON.stringify({ t: 'ok' }));
      } catch (e) { w.close(); }
    });
    w.on('close', () => { clearTimeout(t); if (uid && socks.get(uid)) socks.get(uid).delete(w); });
  });
});
setInterval(() => wss.clients.forEach(w => { if (!w.isAlive) return w.terminate(); w.isAlive = false; w.ping(); }), 30000);

server.listen(PORT, () => console.log('LocalNet запущен: http://localhost:' + PORT));
