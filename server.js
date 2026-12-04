/**
 * بوح — سيرفر صفحة اللينك والـ API (ملف واحد، من غير أي مكتبات خارجية)
 * بيشتغل على أي استضافة Node:  node server.js
 * الإعدادات من متغيرات البيئة: GOOGLE_CLIENT_ID, SESSION_SECRET, LINK_HOST, PUBLIC_BASE
 */
const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');

const PORT = process.env.PORT || 8080;
const LINK_HOST = process.env.LINK_HOST || 'bouh.rf.gd';
const PUBLIC_BASE = process.env.PUBLIC_BASE || ('https://' + LINK_HOST);
const CLIENT_IDS = (process.env.GOOGLE_CLIENT_ID || '').split(',').map(s => s.trim()).filter(Boolean);
const SECRET = process.env.SESSION_SECRET || 'change-me';
const DATA_FILE = process.env.DATA_FILE || '/tmp/bouh-data.json';

// ---------- تخزين بسيط ----------
let db = { users: [], messages: [] };
try { db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch {}
const save = () => { try { fs.writeFileSync(DATA_FILE, JSON.stringify(db)); } catch {} };

const uid = () => crypto.randomUUID();
const userBy = f => db.users.find(f) || null;
const userByGoogleSub = sub => userBy(u => u.googleSub === sub);
const userByHandle = h => userBy(u => u.handle === String(h || '').toLowerCase());
const userById = id => userBy(u => u.id === id);

// ---------- تحقق توكن جوجل ----------
let jwksCache = { at: 0, keys: [] };
async function googleKeys() {
  if (Date.now() - jwksCache.at < 3600_000 && jwksCache.keys.length) return jwksCache.keys;
  const r = await fetch('https://www.googleapis.com/oauth2/v3/certs');
  const j = await r.json();
  jwksCache = { at: Date.now(), keys: j.keys || [] };
  return jwksCache.keys;
}
const b64u = s => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');

async function verifyGoogle(idToken) {
  const [h, p, s] = String(idToken).split('.');
  if (!h || !p || !s) throw new Error('توكن مش صالح');
  const header = JSON.parse(b64u(h).toString());
  const payload = JSON.parse(b64u(p).toString());
  const keys = await googleKeys();
  const key = keys.find(k => k.kid === header.kid);
  if (!key) throw new Error('مفتاح جوجل مش موجود');
  const cert = '-----BEGIN CERTIFICATE-----\n' + key.x5c[0].match(/.{1,64}/g).join('\n') + '\n-----END CERTIFICATE-----\n';
  const pub = crypto.createPublicKey(cert);
  const ok = crypto.verify('RSA-SHA256', Buffer.from(h + '.' + p), pub, b64u(s));
  if (!ok) throw new Error('توقيع مش صالح');
  if (payload.exp * 1000 < Date.now()) throw new Error('توكن منتهي');
  if (!CLIENT_IDS.length || !CLIENT_IDS.includes(payload.aud)) throw new Error('توكن لتطبيق تاني');
  return { sub: payload.sub, email: payload.email || '', name: payload.name || '', picture: payload.picture || '' };
}

// ---------- جلسة ----------
const sign = data => crypto.createHmac('sha256', SECRET).update(data).digest('base64url');
function issueSession(user) {
  const body = Buffer.from(JSON.stringify({ uid: user.id, exp: Date.now() + 90 * 86400_000 })).toString('base64url');
  return body + '.' + sign(body);
}
function readSession(token) {
  const [body, sig] = String(token || '').split('.');
  if (!body || !sig) return null;
  if (sign(body) !== sig) return null;
  const j = JSON.parse(Buffer.from(body, 'base64url').toString());
  return j.exp > Date.now() ? j.uid : null;
}

// ---------- أدوات ----------
const profile = (u, extra) => Object.assign({
  id: u.id, handle: u.handle, name: u.name || '', email: u.email || '', avatarUrl: u.avatarUrl || '',
  notifyEnabled: u.notifyEnabled !== false, acceptingMessages: u.acceptingMessages !== false
}, extra || {});

const senderHash = req => crypto.createHash('sha256')
  .update((req.headers['x-forwarded-for'] || '') + '|' + (req.headers['user-agent'] || '') + '|bouh')
  .digest('hex').slice(0, 32);

const buckets = new Map();
function rateLimit(key, max, win) {
  const now = Date.now(), b = buckets.get(key);
  if (!b || now - b.start > win) { buckets.set(key, { start: now, n: 1 }); return true; }
  b.n++; return b.n <= max;
}

const json = (res, code, obj) => {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(body);
};

function readBody(req) {
  return new Promise(resolve => {
    let data = '';
    req.on('data', c => { data += c; if (data.length > 64_000) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(data || '{}')); } catch { resolve({}); } });
  });
}

// ---------- صفحة اللينك ----------
function linkPage(handle, user) {
  const name = (user && user.name ? user.name.split(' ')[0] : handle);
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const state = !user ? 'notfound' : (user.acceptingMessages === false ? 'closed' : 'form');
  return `<!doctype html>
<html lang="ar" dir="rtl"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<meta name="theme-color" content="#0C0A08"><title>بوح — اكتب لـ ${esc(name)}</title>
<style>
:root{--ink:#0C0A08;--line:#2A231B;--cream:#F4EDE4;--muted:#A29484;--amber:#F2B65A;--amber2:#FFD79A;--clay:#D9765B}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{margin:0;background:var(--ink);color:var(--cream);font-family:system-ui,-apple-system,'Segoe UI',Tahoma,sans-serif;-webkit-text-size-adjust:100%;text-size-adjust:100%;touch-action:manipulation}
body{min-height:100dvh;display:flex;flex-direction:column;align-items:center;padding:26px 20px 34px;background:radial-gradient(120% 70% at 50% -10%,rgba(242,182,90,.16),transparent 60%),var(--ink)}
.wrap{width:100%;max-width:520px;display:flex;flex-direction:column;flex:1}
header{display:flex;align-items:center;gap:10px;opacity:.9}
header .mark{width:34px;height:34px;border-radius:10px;background:radial-gradient(circle at 35% 30%,#FFD79A,#F2B65A 55%,#8a5a1c);box-shadow:0 0 24px rgba(242,182,90,.35)}
header .brand{font-weight:700;font-size:16px}
header .tag{margin-inline-start:auto;color:var(--muted);font-size:12px}
h1{font-size:30px;line-height:1.3;margin:34px 0 6px;font-weight:700}
h1 span{color:var(--amber2)}
p.sub{color:var(--muted);font-size:14px;line-height:1.8;margin:0 0 24px}
.card{background:linear-gradient(180deg,rgba(28,23,18,.96),rgba(18,15,12,.96));border:1px solid var(--line);border-radius:22px;padding:16px}
textarea{width:100%;min-height:150px;resize:none;background:transparent;border:0;outline:0;color:var(--cream);font-family:inherit;font-size:18px;line-height:1.9}
textarea::placeholder{color:#6f6559}
.count{color:var(--muted);font-size:12px;margin:10px 2px 0;text-align:left}
button{border:0;font-family:inherit;cursor:pointer}
.send{background:var(--amber);color:#150F08;font-weight:700;font-size:16px;border-radius:15px;padding:15px;width:100%;margin-top:14px}
.send[disabled]{opacity:.45}
.hint{color:var(--muted);font-size:12px;text-align:center;margin-top:14px;line-height:1.8}
.err{color:var(--clay);font-size:13px;text-align:center;min-height:18px;margin-top:8px}
.done,.state{display:none;text-align:center;padding:40px 10px}
.mark-big{width:96px;height:96px;border-radius:26px;margin:0 auto 18px;background:radial-gradient(circle at 35% 30%,#FFD79A,#F2B65A 55%,#8a5a1c);box-shadow:0 18px 60px rgba(242,182,90,.22)}
footer{margin-top:auto;padding-top:26px;text-align:center;color:#6f6559;font-size:11px;line-height:1.9}
</style></head><body>
<div class="wrap">
  <header><div class="mark"></div><div class="brand">بوح</div><div class="tag">مجهول تمامًا</div></header>
  <div id="form">
    <h1>اكتب لـ <span>${esc(name)}</span> أي حاجة.</h1>
    <p class="sub">الكلام ده بيوصله لوحده، ومش هيعرف مين اللي كتبه. مفيش اسم، مفيش رقم، مفيش أثر.</p>
    <div class="card"><textarea id="msg" maxlength="1000" placeholder="قول اللي في نفسك…"></textarea>
      <div class="count"><span id="len">0</span> / 1000</div></div>
    <div class="err" id="err"></div>
    <button class="send" id="send" disabled>ابعت</button>
    <div class="hint">مش هينفع ترجع في الكلام بعد ما يتبعت. فكر الأول.</div>
  </div>
  <div class="done" id="done"><div class="mark-big"></div><h2 style="font-size:26px;margin:0 0 8px">وصلت.</h2>
    <p class="sub">كلامك بقى عنده. ومحدش هيعرف إنه منك.</p></div>
  <div class="state" id="notfound"><div class="mark-big"></div><h2 style="font-size:24px;margin:0 0 8px">اللينك ده مش شغال</h2><p class="sub">مفيش حد بالاسم ده على بوح.</p></div>
  <div class="state" id="closed"><div class="mark-big"></div><h2 style="font-size:24px;margin:0 0 8px">مقفول دلوقتي</h2><p class="sub">${esc(name)} مش بيستقبل رسايل حاليًا.</p></div>
  <footer><b style="color:var(--muted);font-weight:400">بوح</b> — مساحة للكلام اللي بيتقال في الضلمة.<br>مفيش كوكيز تتبّع، ومفيش بيانات بتتباع.</footer>
</div>
<script>
const H="` + '${esc(handle)}' + `", STATE="` + state + `";
const msg=document.getElementById('msg'),len=document.getElementById('len'),send=document.getElementById('send'),err=document.getElementById('err');
if(STATE!=='form'){document.getElementById('form').style.display='none';document.getElementById(STATE).style.display='block';}
msg.addEventListener('input',()=>{len.textContent=msg.value.length;send.disabled=msg.value.trim().length<2;});
send.addEventListener('click',async()=>{
  const body=msg.value.trim(); if(body.length<2)return;
  send.disabled=true;send.textContent='بيتبعت…';err.textContent='';
  try{
    const r=await fetch('/v1/public/'+encodeURIComponent(H)+'/messages',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({body})});
    if(!r.ok){const j=await r.json().catch(()=>({}));throw new Error(j.error||'مش عارف يبعت دلوقتي');}
    document.getElementById('form').style.display='none';document.getElementById('done').style.display='block';window.scrollTo(0,0);
  }catch(e){err.textContent=e.message;send.disabled=false;send.textContent='ابعت';}
});
</script></body></html>`;
}

// ---------- السيرفر ----------
async function handler(req, res) {
  const url = new URL(req.url, 'http://x');
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const m = req.method;
  const auth = () => {
    const h = req.headers.authorization || '';
    const uid2 = readSession(h.startsWith('Bearer ') ? h.slice(7) : '');
    return uid2 ? userById(uid2) : null;
  };

  try {
    if (path === '/health') return json(res, 200, { ok: true, host: LINK_HOST });

    if (path === '/v1/auth/google' && m === 'POST') {
      const body = await readBody(req);
      let info;
      try { info = await verifyGoogle(body.idToken); } catch (e) { return json(res, 401, { error: 'تسجيل الدخول فشل', detail: String(e.message) }); }
      let user = userByGoogleSub(info.sub);
      if (!user) {
        let base = (info.name || info.email.split('@')[0] || 'bouh').toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 12) || 'bouh';
        let handle = base, i = 0;
        while (userByHandle(handle)) { i++; handle = base + i; }
        user = { id: uid(), googleSub: info.sub, email: info.email, name: info.name, avatarUrl: info.picture, handle, notifyEnabled: true, acceptingMessages: true, createdAt: Date.now() };
        db.users.push(user); save();
      }
      return json(res, 200, { token: issueSession(user), profile: profile(user) });
    }

    if (path === '/v1/me' && m === 'GET') {
      const u = auth(); if (!u) return json(res, 401, { error: 'محتاج تسجيل دخول' });
      const ms = db.messages.filter(x => x.ownerId === u.id);
      return json(res, 200, profile(u, { unreadCount: ms.filter(x => !x.read).length, totalCount: ms.length, savedCount: ms.filter(x => x.saved).length }));
    }

    if (path === '/v1/me' && m === 'PATCH') {
      const u = auth(); if (!u) return json(res, 401, { error: 'محتاج تسجيل دخول' });
      const b = await readBody(req);
      if (typeof b.handle === 'string') {
        const h = b.handle.trim().toLowerCase();
        if (!/^[a-z0-9_]{3,20}$/.test(h)) return json(res, 400, { error: 'اسم غير صالح' });
        const taken = userByHandle(h);
        if (taken && taken.id !== u.id) return json(res, 409, { error: 'الاسم محجوز' });
        u.handle = h;
      }
      if (typeof b.notifyEnabled === 'boolean') u.notifyEnabled = b.notifyEnabled;
      if (typeof b.acceptingMessages === 'boolean') u.acceptingMessages = b.acceptingMessages;
      save();
      return json(res, 200, profile(u));
    }

    if (path === '/v1/inbox' && m === 'GET') {
      const u = auth(); if (!u) return json(res, 401, { error: 'محتاج تسجيل دخول' });
      const list = db.messages.filter(x => x.ownerId === u.id).sort((a, b) => b.createdAt - a.createdAt);
      return json(res, 200, list.map(x => ({ id: x.id, body: x.body, createdAt: x.createdAt, read: x.read, saved: x.saved, reply: x.reply, replyPublished: x.replyPublished })));
    }

    const mm = path.match(/^\/v1\/messages\/([^/]+)(?:\/(read|save|report|reply))?$/);
    if (mm) {
      const u = auth(); if (!u) return json(res, 401, { error: 'محتاج تسجيل دخول' });
      const msg2 = db.messages.find(x => x.id === mm[1]);
      if (!msg2 || msg2.ownerId !== u.id) return json(res, 404, { error: 'مش موجودة' });
      const action = mm[2];
      if (!action && m === 'DELETE') { db.messages = db.messages.filter(x => x.id !== msg2.id); save(); return json(res, 200, { ok: true }); }
      if (action === 'read' && m === 'POST') { msg2.read = true; save(); return json(res, 200, { ok: true }); }
      if (action === 'save' && m === 'POST') { const b = await readBody(req); msg2.saved = !!b.saved; save(); return json(res, 200, { ok: true }); }
      if (action === 'report' && m === 'POST') { db.messages = db.messages.filter(x => x.id !== msg2.id); save(); return json(res, 200, { ok: true }); }
      if (action === 'reply' && m === 'POST') {
        const b = await readBody(req);
        const text = String(b.body || '').slice(0, 1000);
        if (!text) return json(res, 400, { error: 'الرد فاضي' });
        msg2.reply = text; msg2.replyPublished = !!b.publish; save();
        return json(res, 200, { ok: true });
      }
    }

    if (path.startsWith('/v1/public/')) {
      const parts = path.split('/').filter(Boolean); // v1 public handle [messages]
      const handle = (parts[2] || '').toLowerCase();
      const user = userByHandle(handle);
      if (parts.length === 3 && m === 'GET') {
        if (!user) return json(res, 404, { error: 'مفيش حد بالاسم ده' });
        return json(res, 200, {
          handle: user.handle, name: user.name || '', accepting: user.acceptingMessages !== false,
          wall: db.messages.filter(x => x.ownerId === user.id && x.reply && x.replyPublished)
            .sort((a, b) => b.createdAt - a.createdAt).slice(0, 50)
            .map(x => ({ body: x.body, reply: x.reply, createdAt: x.createdAt }))
        });
      }
      if (parts.length === 4 && parts[3] === 'messages' && m === 'POST') {
        const b = await readBody(req);
        const body = String(b.body || '').trim().slice(0, 1000);
        if (body.length < 2) return json(res, 400, { error: 'اكتب حاجة الأول' });
        if (!rateLimit('ip:' + senderHash(req), 20, 3600_000)) return json(res, 429, { error: 'بعثت رسايل كتير، استنى شوية' });
        if (!rateLimit('h:' + handle, 400, 86400_000)) return json(res, 429, { error: 'اللينك مشغول شوية، جرّب بعدين' });
        if (!user) return json(res, 404, { error: 'مفيش حد بالاسم ده' });
        if (user.acceptingMessages === false) return json(res, 403, { error: 'مش بيستقبل رسايل دلوقتي' });
        const item = { id: uid(), ownerId: user.id, body, senderHash: senderHash(req), createdAt: Date.now(), read: false, saved: false, reply: null, replyPublished: false };
        db.messages.push(item); save();
        return json(res, 201, { ok: true, id: item.id });
      }
    }

    // صفحة اللينك
    if (m === 'GET' && /^\/[A-Za-z0-9_]{2,30}$/.test(path)) {
      const handle = path.slice(1).toLowerCase();
      const user = userByHandle(handle);
      res.writeHead(user ? 200 : 404, { 'content-type': 'text/html; charset=utf-8' });
      return res.end(linkPage(handle, user));
    }

    if (m === 'GET' && path === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      return res.end(`<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>بوح</title></head><body style="background:#0C0A08;color:#F4EDE4;font-family:system-ui;display:grid;place-items:center;height:100vh;margin:0"><div style="text-align:center"><h1 style="color:#FFD79A">بوح</h1><p style="color:#A29484">كل لينك هنا شكله ${PUBLIC_BASE}/اسمك</p></div></body></html>`);
    }

    json(res, 404, { error: 'مش موجود' });
  } catch (e) {
    json(res, 500, { error: 'حصل خطأ', detail: String(e.message || e) });
  }
}

module.exports = handler;
if (require.main === module) {
  http.createServer(handler).listen(PORT, () => console.log('بوح شغال على ' + PORT));
}
