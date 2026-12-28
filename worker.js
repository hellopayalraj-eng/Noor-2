const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const sha = async s => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
const rand = () => hex(crypto.getRandomValues(new Uint8Array(32)));

export default {
  async fetch(req, env) {
    const cors = {
      "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN,
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
    };
    const send = (data, status = 200) => Response.json(data, { status, headers: cors });
    if (req.method === "OPTIONS") return new Response(null, { headers: cors });
    const path = new URL(req.url).pathname;
    try {
      if (req.method === "POST" && (path === "/signup" || path === "/login")) {
        const { username, password, code } = await req.json();
        if (!/^[\w.-]{3,30}$/.test(username) || !/^[a-f0-9]{64}$/.test(password))
          return send({ error: "Username 3-30 akshar (a-z, 0-9, _ . -) ka rakho" }, 400);
        let user = await env.DB.prepare("SELECT * FROM users WHERE username=?").bind(username).first();
        if (path === "/signup") {
          if (code !== env.SIGNUP_CODE) return send({ error: "Invite code galat hai" }, 403);
          if (user) return send({ error: "Ye username pehle se hai" }, 409);
          const salt = rand();
          user = await env.DB.prepare("INSERT INTO users (username,salt,hash,created_at) VALUES (?,?,?,?) RETURNING *")
            .bind(username, salt, await sha(salt + password), Date.now()).first();
        } else if (!user || (await sha(user.salt + password)) !== user.hash) {
          return send({ error: "Username ya password galat hai" }, 401);
        }
        const token = rand();
        await env.DB.prepare("INSERT INTO sessions VALUES (?,?,?)")
          .bind(await sha(token), user.id, Date.now() + 30 * 864e5).run();
        return send({ token, username: user.username });
      }

      // Iske neeche sab ke liye login zaroori
      const token = (req.headers.get("Authorization") || "").replace("Bearer ", "");
      const key = await sha(token);
      const me = await env.DB.prepare("SELECT u.id, u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires_at>?")
        .bind(key, Date.now()).first();
      if (!me) return send({ error: "Dobara login karo" }, 401);

      if (path === "/me") return send({ username: me.username });
      if (path === "/logout") {
        await env.DB.prepare("DELETE FROM sessions WHERE token=?").bind(key).run();
        return send({ ok: true });
      }
      if (path === "/project" && req.method === "PUT") {
        const data = await req.text();
        if (data.length > 50000) return send({ error: "Project bahut bada hai" }, 413);
        await env.DB.prepare("INSERT INTO projects VALUES (?1,?2,?3) ON CONFLICT(user_id) DO UPDATE SET data=?2, updated_at=?3")
          .bind(me.id, data, Date.now()).run();
        return send({ ok: true });
      }
      if (path === "/project") {
        const row = await env.DB.prepare("SELECT data FROM projects WHERE user_id=?").bind(me.id).first();
        return send(row ? JSON.parse(row.data) : null);
      }
      if (path === "/image" && req.method === "POST") {
        const { prompt } = await req.json();
        const out = await env.AI.run("@cf/black-forest-labs/flux-1-schnell", { prompt: String(prompt).slice(0, 2000) });
        return send({ image: out.image });
      }
      if (/^\/eleven\/(voices|speech-to-text|text-to-speech\/\w+)$/.test(path)) {
        const headers = { "xi-api-key": env.ELEVENLABS_API_KEY };
        const type = req.headers.get("Content-Type");
        if (type) headers["Content-Type"] = type;
        const r = await fetch("https://api.elevenlabs.io/v1/" + path.slice(8), {
          method: req.method, headers, body: req.method === "GET" ? undefined : req.body,
        });
        return new Response(r.body, { status: r.status, headers: { ...cors, "Content-Type": r.headers.get("Content-Type") || "application/json" } });
      }
      return send({ error: "Not found" }, 404);
    } catch (e) {
      console.error(e);
      return send({ error: "Server error" }, 500);
    }
  },
};
