// Cloudflare Pages Function: /api/quotes
export async function onRequestPost({ request, env }) {
  if (!env.DB) return Response.json({ mode: 'static' }, { status: 501 });
  const b = await request.json();
  if (b.website_hp) return Response.json({ ok: true }); // Honeypot trap
  const name = String(b.name || '').trim().slice(0, 120);
  const phone = String(b.phone || '').trim().slice(0, 30);
  if (!name || !phone) return Response.json({ error: 'اطلاعات ناقص است' }, { status: 400 });
  await env.DB.prepare(
    'INSERT INTO quotes (customer_name, phone, category_name, dimension, area_sqm, city, note) VALUES (?, ?, ?, ?, ?, ?, ?)'
  ).bind(
    name,
    phone,
    String(b.category || '').slice(0, 120),
    String(b.dimension || '').slice(0, 80),
    String(b.area || '').slice(0, 80),
    String(b.city || '').slice(0, 80),
    String(b.note || '').slice(0, 600)
  ).run();
  return Response.json({ ok: true });
}
