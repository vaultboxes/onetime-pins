// ... KEEP ALL YOUR EXISTING CODE AT THE TOP ...
// SESSION_SECONDS, json(), securityHeaders(), b64url(), etc.
// rateLimit(), requireAdmin(), etc. - DO NOT DELETE THOSE

async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();
  if (method === "GET" && path === "/health") return json({ ok: true, service: "OneTime Pins" });

  if (path.startsWith("/api/") && !sameOrigin(request)) return json({ error: "Request origin not allowed." }, 403);

  // ===== YOUR EXISTING LOGIN / PINS CODE - KEEP AS IS =====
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

  // ===== NEW: VEHICLES - ADD THIS BLOCK HERE =====
  if (method === "GET" && path === "/api/vehicles") {
    if (!await requireAdmin(request, env)) return json({ error: "Admin login required." }, 401);
    const rows = await env.DB.prepare(
      `SELECT vehicle_name, registration, status, driver, location, updated_at FROM vehicles ORDER BY vehicle_name ASC`
    ).all();
    return json({ vehicles: rows.results || [] });
  }

  if (method === "POST" && path === "/api/vehicles") {
    if (!await requireAdmin(request, env)) return json({ error: "Admin login required." }, 401);
    const body = await readJson(request);
    if (!body?.vehicle_name || !body?.registration) return json({ error: "vehicle_name and registration required" }, 400);
    const id = crypto.randomUUID();
    await env.DB.prepare(
      `INSERT INTO vehicles (id, vehicle_name, registration, status, driver, location) VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(registration) DO UPDATE SET vehicle_name=excluded.vehicle_name, status=excluded.status, driver=excluded.driver, location=excluded.location, updated_at=CURRENT_TIMESTAMP`
    ).bind(id, body.vehicle_name, body.registration, body.status || 'Ignition Off', body.driver || 'Unassigned', body.location || '').run();
    return json({ ok: true });
  }
  // ===== END VEHICLES =====

  // ... KEEP YOUR EXISTING /api/pins, /api/redeem CODE HERE ...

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

// ONLY ONE export default - at the very bottom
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
