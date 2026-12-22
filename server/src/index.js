// BRICK LAB 서버 (Cloudflare Workers + D1)
// 하는 일: 로그인, 체크한 내용 저장, (선택) 브릭링크 공식 API 시세
// 필요한 연결: D1 데이터베이스를 변수 이름 DB 로 연결
// 선택: BL_CONSUMER_KEY, BL_CONSUMER_SECRET, BL_TOKEN, BL_TOKEN_SECRET (브릭링크 판매자 계정의 API 키)
const SITE = 'https://yr857511-cpu.github.io';
const MAX_USERS = 1;           // 만들 수 있는 계정 수. 처음 만든 사람만 쓸 수 있어요
const MAX_BYTES = 1_500_000;   // 저장 크기 한도
const YEAR = 365 * 864e5;
const te = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async s => hex(await crypto.subtle.digest('SHA-256', te.encode(s)));

async function hashPw(pw, salt) {
  const k = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: te.encode(salt), iterations: 30000 }, k, 256));
}
const same = (a, b) => { let d = a.length ^ b.length; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i % b.length); return d === 0; };

let ready;
const init = db => ready ??= db.batch([
  db.prepare('CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, salt TEXT, hash TEXT, fails INTEGER DEFAULT 0, until INTEGER DEFAULT 0, data TEXT, rev INTEGER DEFAULT 0)'),
  db.prepare('CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, id TEXT, exp INTEGER)'),
]).catch(e => { ready = null; throw e; });

class Err extends Error { constructor(m, s) { super(m); this.s = s; } }

async function login(db, { id, pw, create }) {
  id = String(id ?? '').trim().toLowerCase(); pw = String(pw ?? '');
  if (!id || id.length > 30) throw new Err('이름을 적어 주세요', 400);
  if (pw.length < 4 || pw.length > 100) throw new Err('비밀번호는 4글자 이상이어야 해요', 400);
  const u = await db.prepare('SELECT * FROM users WHERE id=?').bind(id).first(), now = Date.now();
  if (!u) {
    const n = (await db.prepare('SELECT COUNT(*) n FROM users').first()).n;
    if (n >= MAX_USERS) throw new Err('이름이나 비밀번호가 맞지 않아요', 401);
    if (!create) throw new Err('아직 계정이 없어요', 404);
    const salt = rnd(16);
    // 동시에 두 명이 만들어도 한도를 넘지 않게 조건을 함께 확인
    const r = await db.prepare('INSERT INTO users (id,salt,hash) SELECT ?,?,? WHERE (SELECT COUNT(*) FROM users) < ?').bind(id, salt, await hashPw(pw, salt), MAX_USERS).run();
    if (!r.meta.changes) throw new Err('계정을 더 만들 수 없어요', 403);
  } else {
    if (u.until > now) throw new Err(`여러 번 틀려서 잠겼어요. ${Math.ceil((u.until - now) / 6e4)}분 뒤에 다시 해 주세요`, 429);
    if (!same(await hashPw(pw, u.salt), u.hash)) {
      await db.prepare('UPDATE users SET until=CASE WHEN fails>=4 THEN ? ELSE 0 END, fails=CASE WHEN fails>=4 THEN 0 ELSE fails+1 END WHERE id=?').bind(now + 15 * 6e4, id).run();
      throw new Err('이름이나 비밀번호가 맞지 않아요', 401);
    }
    if (u.fails) await db.prepare('UPDATE users SET fails=0, until=0 WHERE id=?').bind(id).run();
  }
  const token = rnd(32);
  await db.batch([
    db.prepare('DELETE FROM sessions WHERE exp<?').bind(now),
    db.prepare('INSERT INTO sessions (token,id,exp) VALUES (?,?,?)').bind(await sha(token), id, now + YEAR),
  ]);
  return { id, token };
}

// ---------- 브릭링크 공식 API ----------
const API = 'https://api.bricklink.com/api/store/v1';
const enc = s => encodeURIComponent(s).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
async function sign(method, url, query, env, nonce, ts) {
  const o = { oauth_consumer_key: env.BL_CONSUMER_KEY, oauth_token: env.BL_TOKEN, oauth_signature_method: 'HMAC-SHA1', oauth_timestamp: String(ts), oauth_nonce: nonce, oauth_version: '1.0' };
  const params = Object.entries({ ...query, ...o }).map(([k, v]) => [enc(k), enc(v)])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : 1)).map(p => p.join('=')).join('&');
  const key = await crypto.subtle.importKey('raw', te.encode(enc(env.BL_CONSUMER_SECRET) + '&' + enc(env.BL_TOKEN_SECRET)), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, te.encode([method, enc(url), enc(params)].join('&'))));
  o.oauth_signature = btoa(String.fromCharCode(...mac));
  return 'OAuth ' + Object.entries(o).map(([k, v]) => `${enc(k)}="${enc(v)}"`).join(', ');
}
async function guide(type, no, guide_type, new_or_used, env) {
  const url = `${API}/items/${type}/${enc(no)}/price`, query = { guide_type, new_or_used, currency_code: 'KRW' };
  const auth = await sign('GET', url, query, env, rnd(16), Math.floor(Date.now() / 1000));
  const r = await fetch(url + '?' + new URLSearchParams(query), { headers: { Authorization: auth } });
  const j = await r.json().catch(() => ({})), code = j.meta?.code ?? r.status;
  if (code === 404) return 0;
  if (code !== 200) throw new Err(`브릭링크 응답 ${code}: ${j.meta?.description || j.meta?.message || ''}`.trim(), 502);
  return +j.data?.unit_quantity > 0 ? +j.data.qty_avg_price || 0 : 0;
}
// 피규어는 중고 판매 평균, 세트는 새것 판매 평균. 팔린 적이 없으면 다음 값을 써요
const ORDER = { M: [['sold', 'U'], ['sold', 'N'], ['stock', 'U']], S: [['sold', 'N'], ['stock', 'N'], ['sold', 'U']] };
async function prices(list, env, ctx) {
  const ids = [...new Set((list || '').split(','))].filter(x => /^[MS]:[\w-]{2,24}$/.test(x)).slice(0, 12), out = {}, cache = caches.default;
  for (const id of ids) {
    const ck = new Request('https://bricklab.cache/' + encodeURIComponent(id)), hit = await cache.match(ck);
    if (hit) { out[id] = await hit.json(); continue; }
    let v = 0;
    for (const [g, c] of ORDER[id[0]]) if ((v = await guide(id[0] === 'M' ? 'MINIFIG' : 'SET', id.slice(2), g, c, env)) > 0) break;
    out[id] = v;
    ctx.waitUntil(cache.put(ck, new Response(JSON.stringify(v), { headers: { 'Cache-Control': 'max-age=86400' } })));
  }
  return out;
}

export default {
  async fetch(req, env, ctx) {
    const cors = { 'Access-Control-Allow-Origin': SITE, 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Allow-Methods': 'GET, POST, PUT', 'Access-Control-Max-Age': '86400' };
    const send = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { ...cors, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    try {
      const u = new URL(req.url), at = req.method + ' ' + u.pathname, db = env.DB;
      if (at === 'GET /') return send({ ok: true, name: 'BRICK LAB', db: !!db });
      if (!db) throw new Err('데이터베이스(DB)가 연결되지 않았어요', 500);
      await init(db);
      const body = async () => {
        const t = await req.text();
        if (te.encode(t).length > MAX_BYTES) throw new Err('저장할 내용이 너무 커요. 직접 넣은 사진을 줄여 주세요', 413);
        try { return JSON.parse(t); } catch { throw new Err('잘못된 요청이에요', 400); }
      };
      if (at === 'POST /login') return send(await login(db, await body()));
      const raw = (req.headers.get('Authorization') || '').replace(/^Bearer /, ''), key = raw && await sha(raw);
      const s = key && await db.prepare('SELECT id FROM sessions WHERE token=? AND exp>?').bind(key, Date.now()).first();
      if (!s) throw new Err('다시 로그인해 주세요', 401);
      if (at === 'POST /logout') { await db.prepare('DELETE FROM sessions WHERE token=?').bind(key).run(); return send({ ok: true }); }
      const price = !!(env.BL_CONSUMER_KEY && env.BL_TOKEN);
      if (at === 'GET /data') {
        const r = await db.prepare('SELECT data,rev FROM users WHERE id=?').bind(s.id).first();
        return send({ rev: r.rev, data: +u.searchParams.get('rev') === r.rev ? undefined : r.data && JSON.parse(r.data), price });
      }
      if (at === 'PUT /data') {
        const b = await body();
        if (!b.data || typeof b.data !== 'object' || !Number.isInteger(b.rev)) throw new Err('잘못된 요청이에요', 400);
        const r = await db.prepare('UPDATE users SET data=?, rev=rev+1 WHERE id=? AND rev=?').bind(JSON.stringify(b.data), s.id, b.rev).run();
        if (!r.meta.changes) throw new Err('다른 기기에서 먼저 바뀌었어요', 409);
        return send({ rev: b.rev + 1 });
      }
      if (at === 'GET /price') { if (!price) throw new Err('브릭링크 키가 아직 없어요', 400); return send(await prices(u.searchParams.get('ids'), env, ctx)); }
      throw new Err('없는 주소예요', 404);
    } catch (e) {
      if (!(e instanceof Err)) console.error(e);
      return send({ error: e instanceof Err ? e.message : '서버에 문제가 생겼어요' }, e.s || 500);
    }
  },
};
