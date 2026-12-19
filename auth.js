// Cloudflare Pages Function: /api/auth
// Server-side PBKDF2-SHA256 verification + HttpOnly Secure SameSite=Strict session cookie + IP lockout
async function pbkdf2Hex(password, salt, iterations = 120000) {
  const enc = new TextEncoder();
  const keyMat = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: enc.encode(salt), iterations, hash: 'SHA-256' },
    keyMat,
    256
  );
  return [...new Uint8Array(bits)].map(b => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function signToken(payload, secret) {
  const enc = new TextEncoder();
  const body = btoa(JSON.stringify(payload));
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(body));
  const sigHex = [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
  return `${body}.${sigHex}`;
}

export async function onRequestPost({ request, env }) {
  if (!env.DB || !env.SESSION_SECRET) {
    return Response.json({ mode: 'static', error: 'Cloud D1 binding not configured' }, { status: 501 });
  }
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const now = Date.now();
  const row = await env.DB.prepare('SELECT attempts, locked_until FROM login_attempts WHERE ip = ?').bind(ip).first();
  if (row && row.locked_until > now) {
    return Response.json({ ok: false, error: 'حساب موقتاً قفل شده است. لطفاً بعداً تلاش کنید.' }, { status: 429 });
  }

  let body;
  try { body = await request.json(); } catch { return Response.json({ ok: false }, { status: 400 }); }
  const { username = '', password = '' } = body;
  const expectedUser = env.ADMIN_USER || 'ghasre_admin';
  const expectedHash = env.ADMIN_PASS_HASH || '';
  const salt = env.ADMIN_SALT || 'ghasre-ajori-brick-palace-v2-salt-9482';
  const computed = await pbkdf2Hex(String(password), salt, 120000);

  if (username === expectedUser && expectedHash && timingSafeEqual(computed, expectedHash)) {
    await env.DB.prepare('DELETE FROM login_attempts WHERE ip = ?').bind(ip).run();
    await env.DB.prepare('INSERT INTO audit_logs (action, actor, ip) VALUES (?, ?, ?)').bind('ورود موفق ابری', username, ip).run();
    const token = await signToken({ u: username, exp: now + 30 * 60 * 1000 }, env.SESSION_SECRET);
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Set-Cookie': `ga_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=1800`
      }
    });
  }

  const attempts = (row ? row.attempts : 0) + 1;
  const lockedUntil = attempts >= 5 ? now + 15 * 60 * 1000 : 0;
  await env.DB.prepare(
    'INSERT INTO login_attempts (ip, attempts, locked_until) VALUES (?, ?, ?) ON CONFLICT(ip) DO UPDATE SET attempts = ?, locked_until = ?'
  ).bind(ip, attempts, lockedUntil, attempts, lockedUntil).run();
  await env.DB.prepare('INSERT INTO audit_logs (action, actor, ip) VALUES (?, ?, ?)').bind('تلاش ناموفق ورود', String(username).slice(0, 40), ip).run();
  return Response.json({ ok: false, error: 'نام کاربری یا رمز عبور نادرست است.' }, { status: 401 });
}

export async function onRequestDelete() {
  return new Response(JSON.stringify({ ok: true }), {
    headers: {
      'Content-Type': 'application/json',
      'Set-Cookie': 'ga_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0'
    }
  });
}
