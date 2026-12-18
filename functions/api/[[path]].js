/**
 * 专注一下 Ultra · 单人 Cloudflare 账号同步服务
 * Cloudflare Worker + D1，零第三方依赖。
 * 路由：/api/health /api/register /api/login /api/logout /api/me /api/sync(GET/PUT)
 * 环境变量：DB（D1 绑定）、SETUP_CODE（首次注册口令，secret）
 */
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
  'Access-Control-Max-Age': '86400',
  'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'no-store'
};
const SESSION_TTL = 90 * 24 * 3600 * 1000;
const PBKDF2_ITER = 100000;
const MAX_PAYLOAD = 8 * 1024 * 1024;
const SETUP_HASH = 'ee51fb792c185f6fe6ce498d9e1727f106ac6157839a362551f0c8bc80506761';

function json(data, status) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, CORS)
  });
}
function b64(bytes) {
  let s = '';
  const u = new Uint8Array(bytes);
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s);
}
function unb64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64url(bytes) {
  return b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  const u = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < u.length; i++) s += u[i].toString(16).padStart(2, '0');
  return s;
}
async function pbkdf2(password, saltB64) {
  const keyMat = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: unb64(saltB64), iterations: PBKDF2_ITER, hash: 'SHA-256' },
    keyMat,
    256
  );
  return b64(bits);
}
function normalizeEmail(v) {
  return String(v || '').trim().toLowerCase();
}
function validEmail(e) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 120;
}
async function createSession(env, userId, request) {
  const raw = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const hash = await sha256Hex(raw);
  const now = Date.now();
  await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,created_at,expires_at,ua) VALUES(?,?,?,?,?)')
    .bind(hash, userId, now, now + SESSION_TTL, (request.headers.get('User-Agent') || '').slice(0, 160))
    .run();
  return raw;
}
async function authUser(request, env) {
  const h = request.headers.get('Authorization') || '';
  const m = /^Bearer\s+([A-Za-z0-9_\-]+)$/.exec(h);
  if (!m) return null;
  const hash = await sha256Hex(m[1]);
  const now = Date.now();
  const row = await env.DB.prepare(
    'SELECT u.id, u.email, u.created_at, s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?'
  ).bind(hash, now).first();
  if (!row) return null;
  /* 剩余有效期不足 15 天时自动续期 */
  if (row.expires_at - now < 15 * 24 * 3600 * 1000) {
    await env.DB.prepare('UPDATE sessions SET expires_at=? WHERE token_hash=?').bind(now + SESSION_TTL, hash).run();
  }
  return { id: row.id, email: row.email, createdAt: row.created_at };
}
const fails = new Map();
function tooMany(ip) {
  const now = Date.now();
  const arr = (fails.get(ip) || []).filter(function (t) { return now - t < 5 * 60 * 1000; });
  fails.set(ip, arr);
  return arr.length >= 10;
}
function noteFail(ip) {
  const arr = fails.get(ip) || [];
  arr.push(Date.now());
  fails.set(ip, arr.slice(-20));
  if (fails.size > 2000) {
    const now = Date.now();
    fails.forEach(function (v, k) { if (!v.some(function (t) { return now - t < 5 * 60 * 1000; })) fails.delete(k); });
  }
}
async function readJson(request) {
  const len = +(request.headers.get('Content-Length') || 0);
  if (len > MAX_PAYLOAD + 1024 * 64) throw new Error('payload_too_large');
  const text = await request.text();
  if (text.length > MAX_PAYLOAD + 1024 * 64) throw new Error('payload_too_large');
  try { return JSON.parse(text || '{}'); } catch (e) { throw new Error('bad_json'); }
}

async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const method = request.method;

  if (method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  if (path === '/' || path === '/api/health') {
    const hasUser = await env.DB.prepare('SELECT COUNT(*) AS c FROM users').first();
    return json({ ok: true, service: 'pomodoro-ultra-sync', time: Date.now(), users: hasUser ? hasUser.c : 0 });
  }

  if (path === '/api/register' && method === 'POST') {
    let body;
    try { body = await readJson(request); } catch (e) { return json({ ok: false, error: 'bad_request' }, 400); }
    const email = normalizeEmail(body.email);
    const password = String(body.password || '');
    const code = String(body.code || '').trim();
    if (!validEmail(email)) return json({ ok: false, error: 'bad_email', message: '邮箱格式不对' }, 400);
    if (password.length < 8 || password.length > 128) return json({ ok: false, error: 'bad_password', message: '密码至少 8 位' }, 400);
    const codeOk = env.SETUP_CODE ? safeEqual(code, env.SETUP_CODE) : safeEqual(await sha256Hex(code), SETUP_HASH);
    if (!codeOk) return json({ ok: false, error: 'bad_code', message: '注册口令不对' }, 403);
    const cnt = await env.DB.prepare('SELECT COUNT(*) AS c FROM users').first();
    if (cnt && +cnt.c >= 1) return json({ ok: false, error: 'registration_closed', message: '这是单人账号系统，注册已关闭' }, 403);
    const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
    const hash = await pbkdf2(password, salt);
    let res;
    try {
      res = await env.DB.prepare('INSERT INTO users(email,pass_hash,salt,created_at) VALUES(?,?,?,?)')
        .bind(email, hash, salt, Date.now()).run();
    } catch (e) {
      return json({ ok: false, error: 'registration_closed', message: '注册已关闭' }, 403);
    }
    const userId = res.meta && res.meta.last_row_id;
    const token = await createSession(env, userId, request);
    return json({ ok: true, token: token, user: { id: userId, email: email } }, 201);
  }

  if (path === '/api/login' && method === 'POST') {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    if (tooMany(ip)) return json({ ok: false, error: 'too_many', message: '尝试太频繁，请 5 分钟后再试' }, 429);
    let body;
    try { body = await readJson(request); } catch (e) { return json({ ok: false, error: 'bad_request' }, 400); }
    const email = normalizeEmail(body.email);
    const password = String(body.password || '');
    if (!validEmail(email) || !password) return json({ ok: false, error: 'bad_credentials', message: '邮箱或密码不对' }, 401);
    const u = await env.DB.prepare('SELECT id,email,pass_hash,salt FROM users WHERE email=?').bind(email).first();
    if (!u) { noteFail(ip); return json({ ok: false, error: 'bad_credentials', message: '邮箱或密码不对' }, 401); }
    const hash = await pbkdf2(password, u.salt);
    if (!safeEqual(hash, u.pass_hash)) { noteFail(ip); return json({ ok: false, error: 'bad_credentials', message: '邮箱或密码不对' }, 401); }
    await env.DB.prepare('DELETE FROM sessions WHERE expires_at<=?').bind(Date.now()).run();
    const token = await createSession(env, u.id, request);
    return json({ ok: true, token: token, user: { id: u.id, email: u.email } });
  }

  if (path === '/api/logout' && method === 'POST') {
    const h = request.headers.get('Authorization') || '';
    const m = /^Bearer\s+([A-Za-z0-9_\-]+)$/.exec(h);
    if (m) {
      const hash = await sha256Hex(m[1]);
      await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(hash).run();
    }
    return json({ ok: true });
  }

  if (path === '/api/me' && method === 'GET') {
    const user = await authUser(request, env);
    if (!user) return json({ ok: false, error: 'unauthorized' }, 401);
    const s = await env.DB.prepare('SELECT rev,updated_at FROM sync_data WHERE user_id=?').bind(user.id).first();
    return json({ ok: true, user: user, sync: s ? { rev: s.rev, updatedAt: s.updated_at } : { rev: 0, updatedAt: 0 } });
  }

  if (path === '/api/sync') {
    const user = await authUser(request, env);
    if (!user) return json({ ok: false, error: 'unauthorized', message: '登录已过期，请重新登录' }, 401);
    if (method === 'GET') {
      const row = await env.DB.prepare('SELECT rev,updated_at,device_id,payload FROM sync_data WHERE user_id=?').bind(user.id).first();
      if (!row) return json({ ok: true, rev: 0, updatedAt: 0, payload: null });
      let p = null;
      try { p = JSON.parse(row.payload); } catch (e) { p = row.payload; }
      return json({ ok: true, rev: row.rev, updatedAt: row.updated_at, deviceId: row.device_id || '', payload: p });
    }
    if (method === 'PUT') {
      let body;
      try { body = await readJson(request); } catch (e) {
        return json({ ok: false, error: e.message === 'payload_too_large' ? 'payload_too_large' : 'bad_request' }, e.message === 'payload_too_large' ? 413 : 400);
      }
      if (body.payload === undefined || body.payload === null) return json({ ok: false, error: 'empty_payload' }, 400);
      const str = typeof body.payload === 'string' ? body.payload : JSON.stringify(body.payload);
      if (str.length > MAX_PAYLOAD) return json({ ok: false, error: 'payload_too_large', message: '数据包超过 8MB' }, 413);
      try { JSON.parse(str); } catch (e) { return json({ ok: false, error: 'bad_payload' }, 400); }
      const baseRev = body.baseRev === undefined || body.baseRev === null ? null : (+body.baseRev || 0);
      const deviceId = String(body.deviceId || '').slice(0, 80);
      const now = Date.now();
      const row = await env.DB.prepare('SELECT rev,updated_at,payload FROM sync_data WHERE user_id=?').bind(user.id).first();
      if (!row) {
        await env.DB.prepare('INSERT INTO sync_data(user_id,rev,updated_at,payload,device_id) VALUES(?,?,?,?,?)')
          .bind(user.id, 1, now, str, deviceId).run();
        return json({ ok: true, rev: 1, updatedAt: now });
      }
      if (baseRev !== null && baseRev !== +row.rev) {
        let p = null;
        try { p = JSON.parse(row.payload); } catch (e) { p = row.payload; }
        return json({ ok: false, error: 'conflict', message: '云端已有更新版本', rev: row.rev, updatedAt: row.updated_at, payload: p }, 409);
      }
      const newRev = +row.rev + 1;
      await env.DB.prepare('UPDATE sync_data SET rev=?,updated_at=?,payload=?,device_id=? WHERE user_id=?')
        .bind(newRev, now, str, deviceId, user.id).run();
      return json({ ok: true, rev: newRev, updatedAt: now });
    }
    return json({ ok: false, error: 'method_not_allowed' }, 405);
  }

  return json({ ok: false, error: 'not_found' }, 404);
}

const worker = {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (e) {
      const msg = String((e && e.message) || e);
      if (/no such table/i.test(msg)) {
        return json({ ok: false, error: 'not_initialized', message: '数据库尚未初始化' }, 500);
      }
      return json({ ok: false, error: 'server_error', message: msg.slice(0, 200) }, 500);
    }
  }
};

export default worker;
export async function onRequest(context) {
  return worker.fetch(context.request, context.env, context.ctx);
}
