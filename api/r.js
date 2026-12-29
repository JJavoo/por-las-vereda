// Comentarios y fotos de la gente. Salen de una vez; la familia puede borrar desde la pagina de administracion.
import { put, get, del, list } from '@vercel/blob';
import { randomBytes, randomUUID, scryptSync, timingSafeEqual, createHmac, createHash } from 'node:crypto';

const ORIGENES = ['https://jjavoo.github.io'];
const MAX_PEND = 200, MAX_TODO = 3000, MAX_FOTO = 2.5e6, DIAS = 30;
const P = { access: 'private' };
const golpes = new Map();

async function leer(ruta) {
  let r; try { r = await get(ruta, { ...P, useCache: false }); } catch (e) { if (e?.name === 'BlobNotFoundError') return null; throw e; }
  if (!r || r.statusCode !== 200) return null;
  return { datos: Buffer.from(await new Response(r.stream).arrayBuffer()), etag: r.blob.etag };
}
const leerJson = async r => { const x = await leer(r); return x && { v: JSON.parse(x.datos.toString('utf8')), etag: x.etag }; };
const guardar = (ruta, v, o = {}) => put(ruta, JSON.stringify(v), { ...P, addRandomSuffix: false, contentType: 'application/json', ...o });
const pub = async () => (await leerJson('publico.json')) || { v: [], etag: null };
async function cambiar(f) {
  for (let i = 0; i < 4; i++) {
    const p = await pub(), n = f(p.v);
    try { await guardar('publico.json', n, p.etag ? { allowOverwrite: true, ifMatch: p.etag } : {}); return; }
    catch (e) { if (i === 3) throw e; }
  }
}
const txt = (v, n) => String(v ?? '').replace(/[\u0000-\u0009\u000b-\u001f\u007f\u202a-\u202e]/g, ' ').replace(/\n{3,}/g, '\n\n').trim().slice(0, n);
const hash = (c, sal) => scryptSync(c, sal, 32).toString('hex');
const igual = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); };
const firma = (s, exp) => exp + '.' + createHmac('sha256', s).update('admin' + exp).digest('hex');
const vale = (s, t) => { const e = +String(t).split('.')[0]; return e > Date.now() && igual(firma(s, e), t); };
const ID = /^\d{13}-[0-9a-f]{8}$/;
function frenar(req, tipo, max, min) {
  const ip = createHash('sha256').update(String(req.headers['x-real-ip'] || '')).digest('hex').slice(0, 16), k = tipo + ip, t = Date.now();
  const l = (golpes.get(k) || []).filter(x => t - x < min * 6e4); l.push(t); golpes.set(k, l);
  if (golpes.size > 5000) golpes.clear();
  return l.length > max;
}

export default async function handler(req, res) {
  const a = String(req.query.a || ''), o = req.headers.origin;
  const mal = (c, m) => res.status(c).json({ error: m });
  res.setHeader('Cache-Control', 'no-store'); res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('X-Robots-Tag', 'noindex');
  if (a === 'lista' || a === 'foto') res.setHeader('Access-Control-Allow-Origin', '*');
  else if (a === 'enviar') {
    res.setHeader('Vary', 'Origin');
    if (ORIGENES.includes(o)) { res.setHeader('Access-Control-Allow-Origin', o); res.setHeader('Access-Control-Allow-Headers', 'content-type'); }
    if (req.method === 'OPTIONS') return res.status(204).end();
    if (!ORIGENES.includes(o)) return mal(403, 'Origen no permitido.');
  }
  try {
    if (a === 'lista' && req.method === 'GET') {
      res.setHeader('Cache-Control', 'public, max-age=0, s-maxage=30, stale-while-revalidate=60');
      return res.json((await pub()).v);
    }
    if (a === 'foto' && req.method === 'GET') {
      const id = String(req.query.id); if (!ID.test(id)) return mal(404, 'No existe.');
      const f = await leer('fotos/' + id + '.jpg'); if (!f) return mal(404, 'No existe.');
      res.setHeader('Cache-Control', 'public, max-age=600, s-maxage=900'); res.setHeader('Content-Type', 'image/jpeg');
      return res.send(f.datos);
    }
    if (req.method !== 'POST') return mal(405, 'No permitido.');
    const b = req.body && typeof req.body === 'object' ? req.body : {};
    if (a === 'enviar') {
      if (b.sitio) return res.json({ ok: true }); // casilla trampa para robots
      const x = { tipo: ['foto', 'comentario', 'carta'].includes(b.tipo) ? b.tipo : '', nombre: txt(b.nombre, 60), texto: txt(b.texto, 1500), fecha: new Date().toISOString() };
      if (!x.tipo || !x.nombre) return mal(400, 'Falta el nombre.');
      if (x.tipo !== 'foto' && x.texto.length < 2) return mal(400, 'Falta el mensaje.');
      if (x.tipo === 'comentario') { x.foto = txt(b.foto, 200); if (!x.foto) return mal(400, 'Falta la foto.'); }
      let img;
      if (x.tipo === 'foto') {
        img = Buffer.from(String(b.imagen || ''), 'base64');
        if (img.length > MAX_FOTO) return mal(413, 'La foto pesa demasiado.');
        if (img.length < 500 || img[0] !== 0xff || img[1] !== 0xd8 || img[2] !== 0xff) return mal(400, 'Esa foto no se pudo leer.');
        x.anio = txt(b.anio, 20);
      }
      if (frenar(req, 'e', 8, 60)) return mal(429, 'Ya envió varios mensajes. Pruebe de nuevo en una hora.');
      if (/https?:|www\./i.test(x.nombre + x.texto + (x.anio || ''))) return mal(400, 'No se pueden poner enlaces.');
      if ((await pub()).v.length >= MAX_TODO) return mal(503, 'Por ahora no se pueden recibir más recuerdos.');
      x.id = Date.now() + '-' + randomBytes(4).toString('hex');
      if (img) await put('fotos/' + x.id + '.jpg', img, { ...P, addRandomSuffix: false, contentType: 'image/jpeg' });
      await cambiar(l => [x, ...l.filter(y => y.id !== x.id)]);
      return res.json({ ok: true, nuevo: x });
    }
    // ---- administracion: solo desde la misma pagina /admin
    if (o && o !== 'https://' + req.headers.host) return mal(403, 'Origen no permitido.');
    const adm = await leerJson('admin.json');
    const sesion = s => res.json({ token: firma(s, Date.now() + DIAS * 864e5) });
    if (a === 'estado') return res.json({ listo: !!adm });
    if (a === 'crear') {
      if (adm) return mal(409, 'Ya hay una clave.');
      if (frenar(req, 'c', 10, 15)) return mal(429, 'Espere unos minutos.');
      if (!process.env.CODIGO_INICIAL || !igual(b.codigo, process.env.CODIGO_INICIAL)) return mal(403, 'Abra el enlace completo para crear la clave.');
      if (String(b.clave || '').length < 10) return mal(400, 'Use al menos 10 letras o números.');
      const sal = randomBytes(16).toString('hex'), s = randomUUID() + randomUUID();
      await guardar('admin.json', { sal, hash: hash(String(b.clave).slice(0, 200), sal), s }); // falla si ya existe
      return sesion(s);
    }
    if (!adm) return mal(403, 'Falta crear la clave.');
    if (a === 'entrar') {
      if (frenar(req, 'l', 8, 15)) return mal(429, 'Muchos intentos. Espere 15 minutos.');
      if (!igual(hash(String(b.clave || '').slice(0, 200), adm.v.sal), adm.v.hash)) return mal(403, 'Clave incorrecta.');
      return sesion(adm.v.s);
    }
    if (!vale(adm.v.s, req.headers['x-token'] || '')) return mal(401, 'Vuelva a entrar.');
    if (a === 'pendientes') {
      const l = await list({ prefix: 'pend/', limit: MAX_PEND + 50 });
      const v = await Promise.all(l.blobs.map(x => leerJson(x.pathname)));
      return res.json({ pendientes: v.filter(Boolean).map(x => x.v).sort((p, q) => p.fecha < q.fecha ? -1 : 1), publicados: (await pub()).v });
    }
    const id = String(b.id); if (!ID.test(id)) return mal(400, 'No existe.');
    if (a === 'verfoto') { const f = await leer('pend-fotos/' + id + '.jpg'); if (!f) return mal(404, 'No existe.'); res.setHeader('Content-Type', 'image/jpeg'); return res.send(f.datos); }
    if (a === 'aprobar') {
      const x = await leerJson('pend/' + id + '.json'); if (!x) return mal(404, 'Ya no está pendiente.');
      if (x.v.tipo === 'foto') { const f = await leer('pend-fotos/' + id + '.jpg'); if (!f) return mal(404, 'Falta la foto.'); await put('fotos/' + id + '.jpg', f.datos, { ...P, addRandomSuffix: false, allowOverwrite: true, contentType: 'image/jpeg' }); }
      await cambiar(l => [x.v, ...l.filter(y => y.id !== id)]);
      await del(['pend/' + id + '.json', 'pend-fotos/' + id + '.jpg']); return res.json({ ok: true });
    }
    if (a === 'borrar') {
      if ((await pub()).v.some(y => y.id === id)) await cambiar(l => l.filter(y => y.id !== id));
      await del(['pend/' + id + '.json', 'pend-fotos/' + id + '.jpg', 'fotos/' + id + '.jpg']); return res.json({ ok: true });
    }
    return mal(404, 'No existe.');
  } catch (e) { console.error(a, e?.name, e?.message); return mal(500, 'Algo falló. Pruebe de nuevo en un momento.'); }
}
