const SESSION_SECONDS = 8 * 60 * 60;
const PIN_DIGITS = 8;
const encoder = new TextEncoder();

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...securityHeaders(), ...extra },
  });
}
function securityHeaders() {
  return {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  };
}
function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function randomToken(bytes = 32) {
  const data = new Uint8Array(bytes);
  crypto.getRandomValues(data);
  return b64url(data);
}
async function sha256(value) {
  return b64url(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}
async function hmac(value, secret) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
}
function constantTimeEqual(a, b) {
  const aa = encoder.encode(String(a));
  const bb = encoder.encode(String(b));
  let diff = aa.length ^ bb.length;
  const n = Math.max(aa.length, bb.length);
  for (let i = 0; i < n; i++) diff |= (aa[i] || 0) ^ (bb[i] || 0);
  return diff === 0;
}
function cookieValue(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return "";
}
function cookie(token, maxAge) {
  return `otp_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}
function clearCookie() {
  return "otp_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0";
}
function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  try { return new URL(origin).host === new URL(request.url).host; } catch { return false; }
}
async function readJson(request) {
  try { return await request.json(); } catch { return null; }
}
async function rateLimit(request, env, scope, limit, seconds) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const bucket = await sha256(`${scope}:${ip}`);
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare("SELECT window_start, count FROM attempts WHERE bucket = ?").bind(bucket).first();
  if (!row || now - row.window_start >= seconds) {
    await env.DB.prepare("INSERT INTO attempts(bucket, window_start, count) VALUES(?, ?, 1) ON CONFLICT(bucket) DO UPDATE SET window_start=excluded.window_start, count=1").bind(bucket, now).run();
    return true;
  }
  if (row.count >= limit) return false;
  await env.DB.prepare("UPDATE attempts SET count = count + 1 WHERE bucket = ?").bind(bucket).run();
  return true;
}
async function requireAdmin(request, env) {
  const token = cookieValue(request, "otp_session");
  if (!token) return false;
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare("SELECT token_hash FROM sessions WHERE token_hash = ? AND expires_at > ?").bind(tokenHash, Math.floor(Date.now() / 1000)).first();
  return !!row;
}
async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();
  if (method === "GET" && path === "/health") return json({ ok: true, service: "OneTime Pins" });

  if (path.startsWith("/api/") && !sameOrigin(request)) return json({ error: "Request origin not allowed." }, 403);

  if (method === "POST" && path === "/api/login") {
    if (!await rateLimit(request, env, "login", 8, 900)) return json({ error: "Too many login attempts. Try again in 15 minutes." }, 429);
    const body = await readJson(request);
    if (!body || typeof body.password !== "string" || !env.ADMIN_PASSWORD) return json({ error: "Login is not configured." }, 503);
    if (!constantTimeEqual(body.password, env.ADMIN_PASSWORD)) return json({ error: "Incorrect password." }, 401);
    const token = randomToken();
    const now = Math.floor(Date.now() / 1000);
    await env.DB.prepare("INSERT INTO sessions(token_hash, created_at, expires_at) VALUES(?, ?, ?)").bind(await sha256(token), now, now + SESSION_SECONDS).run();
    return json({ ok: true, expiresIn: SESSION_SECONDS }, 200, { "Set-Cookie": cookie(token, SESSION_SECONDS) });
  }

  if (method === "POST" && path === "/api/logout") {
    const token = cookieValue(request, "otp_session");
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
    return json({ ok: true }, 200, { "Set-Cookie": clearCookie() });
  }

  if (method === "GET" && path === "/api/me") return json({ authenticated: await requireAdmin(request, env) });

  if (method === "POST" && path === "/api/pins") {
    if (!await requireAdmin(request, env)) return json({ error: "Admin login required." }, 401);
    const body = await readJson(request);
    const minutes = Number(body?.expiresInMinutes ?? 60);
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 10080) return json({ error: "Expiry must be between 1 minute and 7 days." }, 400);
    const note = typeof body?.note === "string" ? body.note.trim().slice(0, 120) : "";
    const now = Math.floor(Date.now() / 1000);
    let pin = "";
    let id = "";
    for (let tries = 0; tries < 5; tries++) {
      const bytes = new Uint32Array(1);
      crypto.getRandomValues(bytes);
      pin = String(bytes[0] % (10 ** PIN_DIGITS)).padStart(PIN_DIGITS, "0");
      id = randomToken(12);
      const digest = await hmac(pin, env.PIN_PEPPER || env.ADMIN_PASSWORD);
      try {
        await env.DB.prepare("INSERT INTO pins(id, pin_hash, created_at, expires_at, note) VALUES(?, ?, ?, ?, ?)").bind(id, digest, now, now + minutes * 60, note).run();
        return json({ id, pin, expiresAt: now + minutes * 60, note });
      } catch (e) { if (tries === 4) throw e; }
    }
    return json({ error: "Could not generate a unique PIN. Try again." }, 500);
  }

  if (method === "GET" && path === "/api/pins") {
    if (!await requireAdmin(request, env)) return json({ error: "Admin login required." }, 401);
    const rows = await env.DB.prepare("SELECT id, created_at, expires_at, used_at, revoked_at, note FROM pins ORDER BY created_at DESC LIMIT 200").all();
    return json({ pins: rows.results || [] });
  }

  if (method === "POST" && path.startsWith("/api/pins/") && path.endsWith("/revoke")) {
    if (!await requireAdmin(request, env)) return json({ error: "Admin login required." }, 401);
    const id = path.slice("/api/pins/".length, -"/revoke".length);
    await env.DB.prepare("UPDATE pins SET revoked_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL").bind(Math.floor(Date.now() / 1000), id).run();
    return json({ ok: true });
  }

  if (method === "POST" && path === "/api/redeem") {
    if (!await rateLimit(request, env, "redeem", 12, 300)) return json({ error: "Too many attempts. Wait five minutes and try again." }, 429);
    const body = await readJson(request);
    const pin = String(body?.pin || "").trim();
    if (!/^\d{8}$/.test(pin)) return json({ error: "Enter the 8-digit PIN." }, 400);
    const digest = await hmac(pin, env.PIN_PEPPER || env.ADMIN_PASSWORD || "missing-secret");
    const now = Math.floor(Date.now() / 1000);
    const result = await env.DB.prepare("UPDATE pins SET used_at = ? WHERE pin_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ? RETURNING id").bind(now, digest, now).first();
    if (!result) return json({ error: "This PIN is invalid, expired, revoked, or already used." }, 404);
    return json({ ok: true, message: "PIN accepted. It can no longer be used." });
  }

  if (method === "GET" && path.startsWith("/api/")) return json({ error: "Not found." }, 404);
  if (env.ASSETS) {
    const response = await env.ASSETS.fetch(request);
    if (response.status !== 404) {
      const headers = new Headers(response.headers);
      for (const [k, v] of Object.entries(securityHeaders())) headers.set(k, v);
      return new Response(response.body, { status: response.status, headers });
    }
  }
  return new Response("Not found", { status: 404, headers: securityHeaders() });
}

export default {
  async fetch(request, env) {
    try { return await handle(request, env); }
    catch (error) {
      console.error("OneTime Pins request failed", error);
      return json({ error: "An internal error occurred." }, 500);
    }
  },
  async scheduled(_event, env) {
    const now = Math.floor(Date.now() / 1000);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now),
      env.DB.prepare("DELETE FROM attempts WHERE window_start < ?").bind(now - 86400),
      env.DB.prepare("DELETE FROM pins WHERE expires_at < ? AND created_at < ?").bind(now - 30 * 86400, now - 30 * 86400),
    ]);
  },
};
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // CORS headers
    const cors = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    };
    if (request.method === 'OPTIONS') return new Response(null, { headers: cors });

    // API: GET /api/vehicles
    if (url.pathname === '/api/vehicles') {
      const { results } = await env.DB.prepare(
        `SELECT vehicle_name, registration, status, driver, location, updated_at 
         FROM vehicles ORDER BY vehicle_name ASC`
      ).all();
      return Response.json(results, { headers: cors });
    }

    // Frontend: GET /
    return new Response(HTML, {
      headers: { 'Content-Type': 'text/html;charset=UTF-8' }
    });
    const HTML = `<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Control Room - Fleet</title>
<style>
  body{font-family:Arial,sans-serif;background:#0f172a;color:#fff;margin:0;padding:16px}
  h1{font-size:20px;margin:0 0 4px} p{color:#94a3b8;margin:0 0 16px;font-size:13px}
  input{width:100%;padding:12px;border-radius:8px;border:0;margin-bottom:12px;font-size:15px}
  .filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
  .filters button{padding:8px 12px;border-radius:20px;border:0;background:#1e293b;color:#fff;cursor:pointer}
  .filters button.active{background:#2563eb}
  table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:10px;overflow:hidden}
  th{ text-align:left;padding:10px;font-size:12px;color:#94a3b8}
  td{padding:10px;border-top:1px solid #334155;font-size:13px;vertical-align:top}
  .badge{padding:4px 8px;border-radius:12px;font-size:11px;font-weight:bold;white-space:nowrap}
  .Driving{background:#166534}.Stationary{background:#854d0e}.Ignition\\ Off{background:#334155}
  .Lost\\ Visibility{background:#7f1d1d}.No\\ Signal{background:#991b1b}
  @media(max-width:700px){ table,thead,tbody,tr,th,td{display:block} th{display:none} td{border:0} tr{border-bottom:8px solid #0f172a} }
</style>
</head>
<body>
<h1>🚚 Control Room - Fleet Live</h1>
<p id="count">Loading...</p>
<input id="search" placeholder="Search vehicle, reg, driver, location...">
<div class="filters">
  <button class="active" data-f="All">All</button>
  <button data-f="Driving">Driving</button>
  <button data-f="Ignition Off">Ignition Off</button>
  <button data-f="Lost Visibility">Lost Visibility</button>
  <button data-f="No Signal">No Signal</button>
  <button data-f="Stationary">Stationary</button>
</div>
<table><thead><tr><th>Vehicle Name</th><th>Registration</th><th>Status</th><th>Driver</th><th>Location</th></tr></thead>
<tbody id="rows"></tbody></table>
<script>
let all=[]; let filter='All';
async function load(){
  const r=await fetch('/api/vehicles'); all=await r.json(); render();
}
function render(){
  const q=document.getElementById('search').value.toLowerCase();
  const filtered=all.filter(v=>{
    const matchFilter = filter==='All' || v.status===filter;
    const matchSearch = (v.vehicle_name+' '+v.registration+' '+v.driver+' '+v.location).toLowerCase().includes(q);
    return matchFilter && matchSearch;
  });
  document.getElementById('count').textContent = filtered.length + ' vehicles shown | ' + all.length + ' total';
  document.getElementById('rows').innerHTML = filtered.map(v=>\`
    <tr><td><b>\${v.vehicle_name}</b></td><td>\${v.registration}</td><td><span class="badge \${v.status}">\${v.status}</span></td><td>\${v.driver}</td><td>\${v.location}</td></tr>
  \`).join('') || '<tr><td colspan=5>No vehicles found</td></tr>';
}
document.getElementById('search').addEventListener('input', render);
document.querySelectorAll('.filters button').forEach(b=>b.onclick=()=>{document.querySelectorAll('.filters button').forEach(x=>x.classList.remove('active'));b.classList.add('active');filter=b.dataset.f;render();});
load();
setInterval(load, 30000); // auto-refresh every 30s
</script>
</body></html>`;
  }
}


