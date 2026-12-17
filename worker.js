export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (url.pathname === "/health") {
        const test = await env.DB.prepare("SELECT 1 as ok").first();
        return Response.json({ ok: true, db: !!test, hasPassword: !!env.ADMIN_PASSWORD });
      }
      return new Response("Worker is running - go to /health", { status: 200 });
    } catch (e) {
      return Response.json({ error: String(e), stack: e.stack }, { status: 500 });
    }
  }
};
