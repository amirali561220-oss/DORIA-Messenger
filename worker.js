const headers = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET,POST,OPTIONS",
  "access-control-allow-headers": "Content-Type,Authorization"
};
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers });
const fail = (detail, status = 400) => json({ detail }, status);
const now = () => new Date().toISOString();
const enc = value => new TextEncoder().encode(value);
const b64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll("=", "").replaceAll("+", "-").replaceAll("/", "_");
const unb64url = value => Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - value.length % 4) % 4)), c => c.charCodeAt(0));

async function passwordHash(password, saltHex) {
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/../g), part => parseInt(part, 16))
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }, key, 256);
  const hex = bytes => [...bytes].map(value => value.toString(16).padStart(2, "0")).join("");
  return hex(salt) + ":" + hex(new Uint8Array(bits));
}
async function checkPassword(password, stored) {
  try {
    const [salt, expected] = stored.split(":");
    return (await passwordHash(password, salt)).split(":")[1] === expected;
  } catch { return false; }
}
async function sign(payload, secret) {
  const head = b64url(enc(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64url(enc(JSON.stringify(payload)));
  const input = head + "." + body;
  const key = await crypto.subtle.importKey("raw", enc(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return input + "." + b64url(await crypto.subtle.sign("HMAC", key, enc(input)));
}
async function verify(token, secret) {
  try {
    const [head, body, signature] = token.split(".");
    const key = await crypto.subtle.importKey("raw", enc(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    if (!await crypto.subtle.verify("HMAC", key, unb64url(signature), enc(head + "." + body))) return null;
    const payload = JSON.parse(new TextDecoder().decode(unb64url(body)));
    return payload.exp >= Date.now() / 1000 ? payload : null;
  } catch { return null; }
}
function validEmail(value) {
  const at = value.indexOf("@");
  const dot = value.lastIndexOf(".");
  return at > 0 && dot > at + 1 && value.length - dot >= 3 && !/\s/.test(value);
}
async function getUser(request, env) {
  const auth = request.headers.get("authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  const payload = await verify(token, env.DORIA_SECRET_KEY);
  if (!payload) return null;
  const session = await env.DB.prepare("SELECT id FROM sessions WHERE id=? AND user_id=?").bind(payload.sid, Number(payload.sub)).first();
  if (!session) return null;
  return env.DB.prepare("SELECT id,email,display_name,created_at FROM users WHERE id=?").bind(Number(payload.sub)).first();
}
async function issueToken(env, userId, deviceId) {
  const sid = b64url(crypto.getRandomValues(new Uint8Array(24)));
  const time = now();
  await env.DB.prepare("INSERT INTO sessions(id,user_id,device_id,created_at,last_seen) VALUES(?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET id=excluded.id,user_id=excluded.user_id,created_at=excluded.created_at,last_seen=excluded.last_seen")
    .bind(sid, userId, deviceId, time, time).run();
  const seconds = Date.now() / 1000;
  return sign({ sub: String(userId), sid, iat: seconds, exp: seconds + 172800 }, env.DORIA_SECRET_KEY);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    const parts = path.split("/").filter(Boolean);

    try {
      if (method === "OPTIONS") return new Response(null, { status: 204, headers });

      // Serve the public app shell without stale cached copies.
      if (method === "GET" && (path === "/" || path === "/index.html")) {
        if (!env.ASSETS) return fail("فایل‌های سایت به Worker متصل نیستند.", 503);
        const asset = await env.ASSETS.fetch(new Request(new URL("/index.html", request.url), { method: "GET", headers: request.headers }));
        const responseHeaders = new Headers(asset.headers);
        responseHeaders.set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
        responseHeaders.set("Pragma", "no-cache");
        responseHeaders.set("X-Content-Type-Options", "nosniff");
        return new Response(asset.body, { status: asset.status, statusText: asset.statusText, headers: responseHeaders });
      }
      if (path === "/health" && method === "GET") {
        await env.DB.prepare("SELECT 1").first();
        return json({ ok: true, app: "DORIA", version: "1.0.0", time: now() });
      }

      if (path === "/register" && method === "POST") {
        const input = await request.json();
        const email = String(input.email || "").trim().toLowerCase();
        const name = String(input.display_name || "").trim();
        const password = String(input.password || "");
        const device = String(input.device_id || "");
        if (!validEmail(email)) return fail("ایمیل معتبر نیست.");
        if (!name || name.length > 40) return fail("نام نمایشی معتبر نیست.");
        if (password.length < 10 || password.length > 128) return fail("رمز عبور باید حداقل ۱۰ نویسه باشد.");
        if (device.length < 20 || device.length > 100) return fail("شناسه دستگاه نامعتبر است.");
        if (await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first()) return fail("این ایمیل قبلاً ثبت شده است.", 409);
        const hashed = await passwordHash(password);
        const result = await env.DB.prepare("INSERT INTO users(email,display_name,password_hash,created_at) VALUES(?,?,?,?)")
          .bind(email, name, hashed, now()).run();
        const userId = result.meta.last_row_id;
        return json({ access_token: await issueToken(env, userId, device), user_id: userId }, 201);
      }

      if (path === "/login" && method === "POST") {
        const input = await request.json();
        const email = String(input.email || "").trim().toLowerCase();
        const password = String(input.password || "");
        const device = String(input.device_id || "");
        if (device.length < 20 || device.length > 100) return fail("شناسه دستگاه نامعتبر است.");
        const user = await env.DB.prepare("SELECT id,password_hash FROM users WHERE email=?").bind(email).first();
        if (!user || !await checkPassword(password, user.password_hash)) return fail("ایمیل یا رمز عبور اشتباه است.", 401);
        return json({ access_token: await issueToken(env, user.id, device), token_type: "bearer" });
      }

      // Serve the public web app before enforcing API authentication.
      if (!path.startsWith("/health") &&
          !["/register", "/login", "/me", "/logout", "/users", "/users/find", "/messages", "/groups", "/blocks", "/reports", "/uploads"].includes(path) &&
          !parts[0]?.match(/^(messages|groups|blocks|reports|uploads)$/)) {
        const asset = await env.ASSETS.fetch(request);
        const responseHeaders = new Headers(asset.headers);
        responseHeaders.set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
        responseHeaders.set("Pragma", "no-cache");
        return new Response(asset.body, { status: asset.status, statusText: asset.statusText, headers: responseHeaders });
      }

      const user = await getUser(request, env);
      if (!user) return fail("ابتدا وارد حساب شوید.", 401);

      if (path === "/me" && method === "GET") return json(user);

      if (path === "/logout" && method === "POST") {
        const auth = request.headers.get("authorization") || "";
        const payload = await verify(auth.slice(7), env.DORIA_SECRET_KEY);
        if (payload) await env.DB.prepare("DELETE FROM sessions WHERE id=?").bind(payload.sid).run();
        return json({ logged_out: true });
      }

      if (path === "/users" && method === "GET") {
        const result = await env.DB.prepare("SELECT id,display_name FROM users WHERE id<>? AND id NOT IN(SELECT blocked_id FROM blocks WHERE blocker_id=?) AND id NOT IN(SELECT blocker_id FROM blocks WHERE blocked_id=?) ORDER BY id DESC LIMIT 200")
          .bind(user.id, user.id, user.id).all();
        return json(result.results);
      }

      if (path === "/users/find" && method === "POST") {
        const input = await request.json();
        const email = String(input.email || "").trim().toLowerCase();
        const found = await env.DB.prepare("SELECT id,email,display_name FROM users WHERE email=?").bind(email).first();
        if (!found || found.id === user.id) return fail("با این ایمیل، کاربر قابل دسترسی پیدا نشد.", 404);
        const blocked = await env.DB.prepare("SELECT 1 FROM blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)")
          .bind(user.id, found.id, found.id, user.id).first();
        return blocked ? fail("با این ایمیل، کاربر قابل دسترسی پیدا نشد.", 404) : json(found);
      }

      if (parts[0] === "messages" && parts.length === 2 && method === "GET") {
        const other = Number(parts[1]);
        const blocked = await env.DB.prepare("SELECT 1 FROM blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)")
          .bind(user.id, other, other, user.id).first();
        if (blocked) return fail("این گفتگو در دسترس نیست.", 403);
        const result = await env.DB.prepare("SELECT id,sender_id,receiver_id,body,created_at FROM messages WHERE(sender_id=? AND receiver_id=?) OR(sender_id=? AND receiver_id=?) ORDER BY id DESC LIMIT 100")
          .bind(user.id, other, other, user.id).all();
        return json(result.results.reverse());
      }

      if (path === "/messages" && method === "POST") {
        const input = await request.json();
        const receiver = Number(input.receiver_id);
        const body = String(input.body || "").trim();
        if (!Number.isInteger(receiver) || receiver <= 0 || receiver === user.id || !body || body.length > 4000) return fail("اطلاعات پیام معتبر نیست.");
        if (!await env.DB.prepare("SELECT id FROM users WHERE id=?").bind(receiver).first()) return fail("کاربر پیدا نشد.", 404);
        const blocked = await env.DB.prepare("SELECT 1 FROM blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)")
          .bind(user.id, receiver, receiver, user.id).first();
        if (blocked) return fail("ارسال پیام ممکن نیست.", 403);
        const result = await env.DB.prepare("INSERT INTO messages(sender_id,receiver_id,body,created_at) VALUES(?,?,?,?)")
          .bind(user.id, receiver, body, now()).run();
        return json({ id: result.meta.last_row_id, sent: true }, 201);
      }

      if (path === "/groups" && method === "GET") {
        const result = await env.DB.prepare("SELECT g.id,g.name,g.owner_id FROM groups_table g JOIN group_members m ON m.group_id=g.id WHERE m.user_id=? ORDER BY g.id DESC").bind(user.id).all();
        return json(result.results);
      }

      if (path === "/groups" && method === "POST") {
        const input = await request.json();
        const name = String(input.name || "").trim();
        if (name.length < 2 || name.length > 60) return fail("نام گروه باید بین ۲ تا ۶۰ نویسه باشد.");
        const result = await env.DB.prepare("INSERT INTO groups_table(name,owner_id,created_at) VALUES(?,?,?)").bind(name, user.id, now()).run();
        const groupId = result.meta.last_row_id;
        await env.DB.prepare("INSERT INTO group_members(group_id,user_id) VALUES(?,?)").bind(groupId, user.id).run();
        return json({ id: groupId, name }, 201);
      }

      if (parts[0] === "groups" && parts.length === 3 && parts[2] === "join" && method === "POST") {
        const groupId = Number(parts[1]);
        if (!await env.DB.prepare("SELECT id FROM groups_table WHERE id=?").bind(groupId).first()) return fail("گروه پیدا نشد.", 404);
        await env.DB.prepare("INSERT OR IGNORE INTO group_members(group_id,user_id) VALUES(?,?)").bind(groupId, user.id).run();
        return json({ joined: true });
      }

      if (parts[0] === "groups" && parts.length === 3 && parts[2] === "messages" && (method === "GET" || method === "POST")) {
        const groupId = Number(parts[1]);
        const member = await env.DB.prepare("SELECT 1 FROM group_members WHERE group_id=? AND user_id=?").bind(groupId, user.id).first();
        if (!member) return fail("عضو این گروه نیستید.", 403);
        if (method === "GET") {
          const result = await env.DB.prepare("SELECT id,sender_id,body,created_at FROM group_messages WHERE group_id=? ORDER BY id DESC LIMIT 100").bind(groupId).all();
          return json(result.results.reverse());
        }
        const input = await request.json();
        const body = String(input.body || "").trim();
        if (!body || body.length > 4000) return fail("متن پیام معتبر نیست.");
        const result = await env.DB.prepare("INSERT INTO group_messages(group_id,sender_id,body,created_at) VALUES(?,?,?,?)").bind(groupId, user.id, body, now()).run();
        return json({ id: result.meta.last_row_id, sent: true }, 201);
      }

      if (parts[0] === "blocks" && parts.length === 2 && method === "POST") {
        const target = Number(parts[1]);
        if (target === user.id) return fail("شناسه نامعتبر است.");
        if (!await env.DB.prepare("SELECT id FROM users WHERE id=?").bind(target).first()) return fail("کاربر پیدا نشد.", 404);
        await env.DB.prepare("INSERT OR IGNORE INTO blocks(blocker_id,blocked_id,created_at) VALUES(?,?,?)").bind(user.id, target, now()).run();
        return json({ blocked: true }, 201);
      }

      if (path === "/reports" && method === "POST") {
        const input = await request.json();
        const target = Number(input.reported_user_id);
        const reason = String(input.reason || "").trim();
        const details = String(input.details || "").trim();
        if (!await env.DB.prepare("SELECT id FROM users WHERE id=?").bind(target).first()) return fail("کاربر پیدا نشد.", 404);
        if (reason.length < 3 || reason.length > 80 || details.length > 1000) return fail("اطلاعات گزارش معتبر نیست.");
        const result = await env.DB.prepare("INSERT INTO reports(reporter_id,reported_user_id,reason,details,created_at) VALUES(?,?,?,?,?)").bind(user.id, target, reason, details, now()).run();
        return json({ report_id: result.meta.last_row_id, status: "pending" }, 201);
      }

      if (path === "/uploads" && method === "POST") return fail("ذخیره‌سازی عکس و ویدئو هنوز فعال نشده؛ R2 باید در Cloudflare فعال شود.", 503);
      if (path.startsWith("/media/")) return fail("ذخیره‌سازی رسانه هنوز فعال نشده است.", 503);

      if (env.ASSETS) return env.ASSETS.fetch(request);
      return fail("مسیر پیدا نشد.", 404);
    } catch (error) {
      console.error("DORIA request failed", { path, method, error: String(error?.message || error) });
      return fail("خطای داخلی سرور. کد پیگیری: DORIA-500", 500);
    }
  }
};
