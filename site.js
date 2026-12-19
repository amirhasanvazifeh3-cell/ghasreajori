// Cloudflare Pages Function: /api/site
// Syncs full site configuration with D1 when bound
async function verifyCookie(request, secret) {
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(/ga_session=([^;]+)/);
  if (!match || !secret) return null;
  const [body, sigHex] = match[1].split('.');
  if (!body || !sigHex) return null;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const expectedSig = [...new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(body)))].map(b => b.toString(16).padStart(2, '0')).join('');
  if (expectedSig !== sigHex) return null;
  const payload = JSON.parse(atob(body));
  return payload.exp > Date.now() ? payload : null;
}

export async function onRequestGet({ env }) {
  if (!env.DB) return Response.json({ mode: 'static' }, { status: 404 });
  const row = await env.DB.prepare("SELECT value FROM site_config WHERE key = 'main'").first();
  if (!row) return Response.json({ mode: 'empty' }, { status: 404 });
  const parsed = JSON.parse(row.value);
  delete parsed.security;
  delete parsed.auditLog;
  return Response.json(parsed, { headers: { 'Cache-Control': 'no-store' } });
}

export async function onRequestPut({ request, env }) {
  if (!env.DB) return Response.json({ error: 'D1 not bound' }, { status: 501 });
  const session = await verifyCookie(request, env.SESSION_SECRET);
  if (!session) return Response.json({ error: 'Unauthorized' }, { status: 401 });
  const payload = await request.json();
  await env.DB.prepare(
    "INSERT INTO site_config (key, value, updated_at) VALUES ('main', ?, CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP"
  ).bind(JSON.stringify(payload)).run();
  return Response.json({ ok: true });
}
