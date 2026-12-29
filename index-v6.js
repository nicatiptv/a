/**
 * Profesyonel IPTV Yönetim Paneli — Cloudflare Workers + D1
 * Tam Özellikli: Canlı Kanallar, VOD, M3U/M3U8, Xtream Codes, Stalker/MAG (MAC),
 * Kategori Yönetimi, DNS/IP Testi, Otomatik Senkron, Sağlık Taraması ve Raporlar.
 * Turso bağımlılığı yoktur; doğrudan env.DB (Cloudflare D1) kullanır.
 *
 * Güncellemeler (v5):
 * - Xtream Codes sayısal category_id düzeltmesi (get_live_categories & get_live_streams birebir aynı sayısal ID'yi döndürür)
 * - Xtream Codes standart rota desteği (/live/:user/:pass/:id.m3u8 veya .ts)
 * - 302 Direct Yönlendirme (proxyStream)
 * - M3U içe aktarma 2000 kanal limiti ve 50'li parçalı batch desteği
 */

const DEFAULT_ADMIN_USER = "admin";
const DEFAULT_ADMIN_PASS = "admin123";
const SESSION_TTL_SEC = 60 * 60 * 24 * 7; // 7 gün

// =========================================================
// 1. VERİTABANI ŞEMASI (Otomatik Kurulum)
// =========================================================
let schemaReady = false;

async function ensureSchema(db) {
  if (schemaReady) return;
  const stmts = [
    `CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT
    )`,
    `CREATE TABLE IF NOT EXISTS categories (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT UNIQUE NOT NULL,
      sort_order INTEGER DEFAULT 0,
      default_dns TEXT DEFAULT ''
    )`,
    `CREATE TABLE IF NOT EXISTS channels (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      stream_url TEXT NOT NULL,
      backup_url TEXT DEFAULT '',
      logo TEXT DEFAULT '',
      group_name TEXT DEFAULT 'Genel',
      epg_id TEXT DEFAULT '',
      custom_headers TEXT DEFAULT '',
      is_active INTEGER DEFAULT 1,
      fail_count INTEGER DEFAULT 0,
      last_status INTEGER DEFAULT 0,
      last_checked TEXT DEFAULT '',
      views INTEGER DEFAULT 0,
      is_vod INTEGER DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      mac_address TEXT DEFAULT '',
      portal_mode TEXT DEFAULT 'both',
      max_connections INTEGER DEFAULT 1,
      expires_at TEXT DEFAULT '',
      is_active INTEGER DEFAULT 1,
      allowed_groups TEXT DEFAULT '',
      notes TEXT DEFAULT '',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS sync_sources (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      last_sync TEXT DEFAULT '',
      last_count INTEGER DEFAULT 0,
      is_active INTEGER DEFAULT 1
    )`,
    `CREATE TABLE IF NOT EXISTS dns_hosts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      host TEXT UNIQUE NOT NULL,
      label TEXT DEFAULT '',
      last_status TEXT DEFAULT '',
      last_latency_ms INTEGER DEFAULT 0,
      last_checked TEXT DEFAULT ''
    )`,
    `CREATE TABLE IF NOT EXISTS logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      level TEXT DEFAULT 'INFO',
      module TEXT DEFAULT 'SYSTEM',
      message TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`
  ];

  await db.batch(stmts.map((s) => db.prepare(s)));

  const defaults = [
    ["admin_user", DEFAULT_ADMIN_USER],
    ["admin_pass", DEFAULT_ADMIN_PASS],
    ["global_user_agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"],
    ["global_referer", ""],
    ["server_label", "popescu"],
    ["stalker_portal_enabled", "1"],
    ["xtream_enabled", "1"],
    ["direct_mode_default", "0"]
  ];
  await db.batch(
    defaults.map(([k, v]) =>
      db.prepare(`INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)`).bind(k, v)
    )
  );
  schemaReady = true;
}

// =========================================================
// 2. YARDIMCI FONKSİYONLAR
// =========================================================
function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      ...extra
    }
  });
}

function getCookie(req, name) {
  const cookie = req.headers.get("Cookie") || "";
  const m = cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return m ? decodeURIComponent(m[1]) : null;
}

function randomToken(len = 24) {
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  const aa = String(a || "");
  const bb = String(b || "");
  if (aa.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < aa.length; i++) diff |= aa.charCodeAt(i) ^ bb.charCodeAt(i);
  return diff === 0;
}

function normalizeMac(mac) {
  return String(mac || "").trim().toUpperCase().replace(/[^0-9A-F:]/g, "");
}

function cleanChannelName(name) {
  return String(name || "")
    .replace(/\b(TR|HD|FHD|UHD|4K|SD|HEVC|H265|VIP|RAW)\b\s*[:|-]?/gi, " ")
    .replace(/\s+/g, " ")
    .trim();
}

async function getSettingsMap(db) {
  const { results } = await db.prepare(`SELECT key, value FROM settings`).all();
  const map = {};
  for (const r of results || []) map[r.key] = r.value;
  return map;
}

async function addLog(db, level, module, message) {
  try {
    await db
      .prepare(`INSERT INTO logs (level, module, message) VALUES (?, ?, ?)`)
      .bind(level, module, String(message).slice(0, 500))
      .run();
  } catch {}
}

function parseM3U(text) {
  const lines = String(text || "").split(/\r?\n/);
  const items = [];
  let current = null;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("#EXTINF:")) {
      const name = (line.split(",").pop() || "Kanal").trim();
      const logo = (line.match(/tvg-logo="([^"]*)"/i) || [])[1] || "";
      const group = (line.match(/group-title="([^"]*)"/i) || [])[1] || "Genel";
      const epgId = (line.match(/tvg-id="([^"]*)"/i) || [])[1] || "";
      current = { name, logo, group_name: group, epg_id: epgId };
    } else if (!line.startsWith("#") && /^https?:\/\//i.test(line)) {
      if (current) {
        items.push({ ...current, stream_url: line });
        current = null;
      } else {
        items.push({
          name: line.split("/").pop() || "Kanal",
          stream_url: line,
          logo: "",
          group_name: "Genel",
          epg_id: ""
        });
      }
    }
  }
  return items;
}

async function checkAdminAuth(req, db) {
  const token =
    getCookie(req, "iptv_session") ||
    (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
  if (!token) return null;
  const now = Math.floor(Date.now() / 1000);
  const row = await db
    .prepare(`SELECT token, username, expires_at FROM sessions WHERE token = ? AND expires_at > ?`)
    .bind(token, now)
    .first();
  return row || null;
}

async function verifyStreamUser(db, username, password) {
  if (!username || !password) return null;
  const user = await db
    .prepare(`SELECT * FROM users WHERE username = ? AND is_active = 1`)
    .bind(username)
    .first();
  if (!user) return null;
  if (!timingSafeEqual(user.password, password)) return null;
  if (user.expires_at && new Date(user.expires_at).getTime() < Date.now()) return null;
  return user;
}

// =========================================================
// 3. PROXY & 302 DIRECT YÖNLENDİRME MOTORU
// =========================================================
async function proxyStream(req, db, channel) {
  try {
    await db.prepare(`UPDATE channels SET views = views + 1 WHERE id = ?`).bind(channel.id).run();
  } catch {}
  return Response.redirect(channel.stream_url, 302);
}

// =========================================================
// 4. WORKER FETCH HANDLER
// =========================================================
export default {
  async fetch(req, env) {
    const db = env.DB;
    if (!db) {
      return new Response("D1 veritabanı (env.DB) bağlı değil! wrangler.toml dosyasını kontrol edin.", { status: 500 });
    }
    await ensureSchema(db);

    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    if (method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization"
        }
      });
    }

    // -------------------------------------------------------
    // A. GİRİŞ & ÇIKIŞ
    // -------------------------------------------------------
    if (path === "/api/login" && method === "POST") {
      const body = await req.json().catch(() => ({}));
      const settings = await getSettingsMap(db);
      if (
        timingSafeEqual(body.username, settings.admin_user || DEFAULT_ADMIN_USER) &&
        timingSafeEqual(body.password, settings.admin_pass || DEFAULT_ADMIN_PASS)
      ) {
        const token = randomToken(24);
        const expires = Math.floor(Date.now() / 1000) + SESSION_TTL_SEC;
        await db.prepare(`INSERT INTO sessions (token, username, expires_at) VALUES (?, ?, ?)`)
          .bind(token, body.username, expires).run();
        await addLog(db, "INFO", "AUTH", `Admin girişi: ${body.username}`);
        return json({ ok: true, token }, 200, {
          "Set-Cookie": `iptv_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_TTL_SEC}`
        });
      }
      return json({ ok: false, error: "Kullanıcı adı veya parola hatalı" }, 401);
    }

    if (path === "/api/logout" && method === "POST") {
      const token = getCookie(req, "iptv_session");
      if (token) await db.prepare(`DELETE FROM sessions WHERE token = ?`).bind(token).run();
      return json({ ok: true }, 200, {
        "Set-Cookie": `iptv_session=; Path=/; HttpOnly; Max-Age=0`
      });
    }

    // -------------------------------------------------------
    // B. CANLI YAYIN PROXY (/stream/:id, /live/:id.m3u8 veya /live/:user/:pass/:id.m3u8/.ts)
    // -------------------------------------------------------
    const streamMatch = path.match(/^\/(?:stream|live)(?:\/[^/]+\/[^/]+)?\/(\d+)(?:\.\w+)?$/);
    if (streamMatch) {
      const id = Number(streamMatch[1]);
      const channel = await db.prepare(`SELECT * FROM channels WHERE id = ? AND is_active = 1`).bind(id).first();
      if (!channel) return new Response("Kanal bulunamadı", { status: 404 });
      return proxyStream(req, db, channel);
    }

    // -------------------------------------------------------
    // C. M3U / M3U8 ÇIKTISI (/playlist.m3u veya /get.php)
    // -------------------------------------------------------
    if (path === "/playlist.m3u" || path === "/get.php") {
      const user = url.searchParams.get("username");
      const pass = url.searchParams.get("password");
      const direct = url.searchParams.get("direct") === "1";

      if (user || pass) {
        const valid = await verifyStreamUser(db, user, pass);
        if (!valid) return new Response("Unauthorized", { status: 401 });
      }

      const { results } = await db
        .prepare(`SELECT * FROM channels WHERE is_active = 1 AND is_vod = 0 ORDER BY group_name, name`)
        .all();

      const lines = ["#EXTM3U"];
      for (const ch of results || []) {
        const link = direct ? ch.stream_url : `${url.origin}/stream/${ch.id}`;
        lines.push(`#EXTINF:-1 tvg-id="${ch.epg_id || ""}" tvg-logo="${ch.logo || ""}" group-title="${ch.group_name || "Genel"}",${ch.name}`);
        lines.push(link);
      }

      return new Response(lines.join("\n"), {
        headers: {
          "Content-Type": "audio/x-mpegurl; charset=utf-8",
          "Content-Disposition": `attachment; filename="playlist.m3u"`,
          "Access-Control-Allow-Origin": "*"
        }
      });
    }

    // -------------------------------------------------------
    // D. XTREAM CODES API (/player_api.php)
    // -------------------------------------------------------
    if (path === "/player_api.php") {
      const username = url.searchParams.get("username") || "";
      const password = url.searchParams.get("password") || "";
      const action = url.searchParams.get("action") || "";
      const direct = url.searchParams.get("direct") === "1";

      const user = await verifyStreamUser(db, username, password);
      if (!user) return json({ user_info: { auth: 0 } }, 401);

      if (!action) {
        return json({
          user_info: {
            username: user.username,
            password: user.password,
            auth: 1,
            status: "Active",
            exp_date: user.expires_at ? Math.floor(new Date(user.expires_at).getTime() / 1000) : null,
            max_connections: String(user.max_connections || 1),
            active_cons: "0",
            allowed_output_formats: ["m3u8", "ts"]
          },
          server_info: {
            url: url.hostname,
            port: url.protocol === "https:" ? "443" : "80",
            https_port: "443",
            server_protocol: url.protocol.replace(":", ""),
            timezone: "Europe/Istanbul",
            timestamp_now: Math.floor(Date.now() / 1000)
          }
        });
      }

      if (action === "get_live_categories") {
        const { results } = await db
          .prepare(`SELECT DISTINCT group_name FROM channels WHERE is_active = 1 AND is_vod = 0 ORDER BY group_name`)
          .all();
        return json((results || []).map((r, i) => ({
          category_id: String(i + 1),
          category_name: r.group_name || "Genel",
          parent_id: 0
        })));
      }

      if (action === "get_live_streams") {
        const { results: cats } = await db
          .prepare(`SELECT DISTINCT group_name FROM channels WHERE is_active = 1 AND is_vod = 0 ORDER BY group_name`)
          .all();
        const catMap = {};
        (cats || []).forEach((r, i) => {
          catMap[r.group_name || "Genel"] = String(i + 1);
        });

        const { results } = await db
          .prepare(`SELECT * FROM channels WHERE is_active = 1 AND is_vod = 0 ORDER BY id DESC`)
          .all();
        return json((results || []).map((ch, idx) => ({
          num: idx + 1,
          name: ch.name,
          stream_type: "live",
          stream_id: ch.id,
          stream_icon: ch.logo || "",
          epg_channel_id: ch.epg_id || "",
          category_id: catMap[ch.group_name || "Genel"] || "1",
          direct_source: direct ? ch.stream_url : `${url.origin}/stream/${ch.id}`
        })));
      }

      if (action === "get_vod_streams") {
        const { results } = await db
          .prepare(`SELECT * FROM channels WHERE is_active = 1 AND is_vod = 1 ORDER BY id DESC`)
          .all();
        return json((results || []).map((ch, idx) => ({
          num: idx + 1,
          name: ch.name,
          stream_type: "movie",
          stream_id: ch.id,
          stream_icon: ch.logo || "",
          direct_source: ch.stream_url
        })));
      }

      return json([]);
    }

    // -------------------------------------------------------
    // E. STALKER / MAG PORTAL (/c/portal.php veya /stalker_portal/server/load.php)
    // -------------------------------------------------------
    if (path === "/c/portal.php" || path === "/stalker_portal/server/load.php") {
      const mac = normalizeMac(url.searchParams.get("mac") || "");
      const type = url.searchParams.get("type") || "";
      const action = url.searchParams.get("action") || "";

      if (type === "stb" && action === "handshake") {
        return json({ js: { token: randomToken(16), random: "123456" } });
      }

      if (mac) {
        const user = await db
          .prepare(`SELECT * FROM users WHERE UPPER(mac_address) = ? AND is_active = 1`)
          .bind(mac).first();
        if (!user) return json({ js: { status: 0, msg: "MAC yetkisiz" } }, 403);
        if (user.expires_at && new Date(user.expires_at).getTime() < Date.now()) {
          return json({ js: { status: 0, msg: "MAC süresi dolmuş" } }, 403);
        }
      }

      if (type === "itv" && action === "get_all_channels") {
        const { results } = await db
          .prepare(`SELECT id, name, stream_url, logo, group_name FROM channels WHERE is_active = 1 AND is_vod = 0`)
          .all();
        return json({
          js: {
            total_items: (results || []).length,
            data: (results || []).map((ch) => ({
              id: String(ch.id),
              name: ch.name,
              cmd: `ffmpeg ${url.origin}/stream/${ch.id}`,
              logo: ch.logo || ""
            }))
          }
        });
      }

      if (type === "itv" && action === "get_genres") {
        const { results } = await db
          .prepare(`SELECT DISTINCT group_name FROM channels WHERE is_active = 1 AND is_vod = 0 ORDER BY group_name`)
          .all();
        return json({
          js: (results || []).map((r, i) => ({
            id: String(i + 1),
            title: r.group_name || "Genel",
            alias: (r.group_name || "genel").toLowerCase().replace(/\s+/g, "_")
          }))
        });
      }

      return json({ js: { status: 1, msg: "Stalker Portal Aktif" } });
    }

    // -------------------------------------------------------
    // F. ADMİN API UÇ NOKTALARI
    // -------------------------------------------------------
    if (path.startsWith("/api/")) {
      const session = await checkAdminAuth(req, db);
      if (!session) return json({ error: "Oturum gerekli" }, 401);

      if (path === "/api/stats" && method === "GET") {
        const total = await db.prepare(`SELECT COUNT(*) AS c FROM channels WHERE is_vod = 0`).first();
        const active = await db.prepare(`SELECT COUNT(*) AS c FROM channels WHERE is_active = 1 AND is_vod = 0`).first();
        const passive = await db.prepare(`SELECT COUNT(*) AS c FROM channels WHERE is_active = 0 AND is_vod = 0`).first();
        const vod = await db.prepare(`SELECT COUNT(*) AS c FROM channels WHERE is_vod = 1`).first();
        const users = await db.prepare(`SELECT COUNT(*) AS c FROM users`).first();
        const xtreamUsers = await db.prepare(`SELECT COUNT(*) AS c FROM users WHERE username != '' AND password != ''`).first();
        const macUsers = await db.prepare(`SELECT COUNT(*) AS c FROM users WHERE mac_address != ''`).first();
        const top = await db.prepare(`SELECT id, name, group_name, views FROM channels ORDER BY views DESC LIMIT 8`).all();
        return json({
          total: total?.c || 0,
          active: active?.c || 0,
          passive: passive?.c || 0,
          vod: vod?.c || 0,
          users: users?.c || 0,
          xtreamUsers: xtreamUsers?.c || 0,
          macUsers: macUsers?.c || 0,
          topChannels: top?.results || []
        });
      }

      // Kanallar
      if (path === "/api/channels" && method === "GET") {
        const q = (url.searchParams.get("q") || "").trim();
        const isVod = url.searchParams.get("vod") === "1" ? 1 : 0;
        let sql = `SELECT * FROM channels WHERE is_vod = ?`;
        const params = [isVod];
        if (q) {
          sql += ` AND (name LIKE ? OR stream_url LIKE ? OR group_name LIKE ?)`;
          params.push(`%${q}%`, `%${q}%`, `%${q}%`);
        }
        sql += ` ORDER BY id DESC LIMIT 1000`;
        const { results } = await db.prepare(sql).bind(...params).all();
        return json({ channels: results || [] });
      }

      if (path === "/api/channels" && method === "POST") {
        const b = await req.json();
        await db.prepare(
          `INSERT INTO channels (name, stream_url, backup_url, logo, group_name, epg_id, custom_headers, is_vod, is_active)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          b.name || "Yeni Kanal", b.stream_url || "", b.backup_url || "",
          b.logo || "", b.group_name || "Genel", b.epg_id || "",
          b.custom_headers || "", b.is_vod ? 1 : 0, b.is_active === 0 ? 0 : 1
        ).run();
        return json({ ok: true });
      }

      if (path === "/api/channels/bulk-delete" && method === "POST") {
        const { ids } = await req.json();
        if (Array.isArray(ids) && ids.length) {
          const ph = ids.map(() => "?").join(",");
          await db.prepare(`DELETE FROM channels WHERE id IN (${ph})`).bind(...ids).run();
        }
        return json({ ok: true });
      }

      if (path === "/api/channels/health-check" && method === "POST") {
        const { results } = await db.prepare(`SELECT id, stream_url, fail_count FROM channels WHERE is_vod = 0 LIMIT 20`).all();
        let okCount = 0, failCount = 0;
        for (const ch of results || []) {
          try {
            const r = await fetch(ch.stream_url, { method: "HEAD" });
            if (r.ok || r.status === 405 || r.status === 403) {
              okCount++;
              await db.prepare(`UPDATE channels SET fail_count = 0, last_status = ?, last_checked = datetime('now') WHERE id = ?`).bind(r.status, ch.id).run();
            } else {
              failCount++;
              const fc = (ch.fail_count || 0) + 1;
              await db.prepare(`UPDATE channels SET fail_count = ?, is_active = CASE WHEN ? >= 3 THEN 0 ELSE is_active END, last_status = ?, last_checked = datetime('now') WHERE id = ?`).bind(fc, fc, r.status, ch.id).run();
            }
          } catch {
            failCount++;
            const fc = (ch.fail_count || 0) + 1;
            await db.prepare(`UPDATE channels SET fail_count = ?, is_active = CASE WHEN ? >= 3 THEN 0 ELSE is_active END, last_status = 0, last_checked = datetime('now') WHERE id = ?`).bind(fc, fc, ch.id).run();
          }
        }
        await addLog(db, "INFO", "HEALTH", `Tarama: ${okCount} aktif, ${failCount} hatalı`);
        return json({ ok: true, okCount, failCount });
      }

      // M3U İçe Aktar (2000 kanal desteği + 50'li Parçalı Batch)
      if (path === "/api/import-m3u" && method === "POST") {
        try {
          const b = await req.json();
          let text = (b.content || "").trim();

          if (!text && b.url) {
            const r = await fetch(b.url.trim(), {
              headers: {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Accept": "*/*"
              },
              redirect: "follow"
            });
            if (!r.ok) {
              return json({ ok: false, imported: 0, error: `M3U URL erişilemedi: HTTP ${r.status}` }, 400);
            }
            text = await r.text();
          }

          if (!text) {
            return json({ ok: false, imported: 0, error: "Boş içerik veya geçersiz URL" }, 400);
          }

          const items = parseM3U(text);
          if (!items.length) {
            return json({
              ok: false,
              imported: 0,
              error: "M3U içinde geçerli kanal bulunamadı (#EXTINF veya http:// satırlarını kontrol edin)."
            }, 400);
          }

          const limitItems = items.slice(0, 2000);
          let imported = 0;
          const CHUNK_SIZE = 50;

          for (let i = 0; i < limitItems.length; i += CHUNK_SIZE) {
            const chunk = limitItems.slice(i, i + CHUNK_SIZE);
            const stmts = chunk.map((it) =>
              db.prepare(
                `INSERT INTO channels (name, stream_url, logo, group_name, epg_id) VALUES (?, ?, ?, ?, ?)`
              ).bind(
                b.cleanNames ? cleanChannelName(it.name) : it.name,
                it.stream_url,
                it.logo || "",
                it.group_name || "Genel",
                it.epg_id || ""
              )
            );
            await db.batch(stmts);
            imported += chunk.length;
          }

          await addLog(db, "INFO", "M3U", `${imported} kanal aktarıldı`);
          return json({ ok: true, imported });
        } catch (err) {
          await addLog(db, "ERROR", "M3U", err.message || String(err));
          return json({ ok: false, imported: 0, error: err.message || "İçe aktarma hatası" }, 500);
        }
      }

      // Kullanıcılar / Xtream / Stalker MAC
      if (path === "/api/users" && method === "GET") {
        const { results } = await db.prepare(`SELECT * FROM users ORDER BY id DESC`).all();
        return json({ users: results || [] });
      }

      if (path === "/api/users" && method === "POST") {
        const b = await req.json();
        await db.prepare(
          `INSERT INTO users (username, password, mac_address, max_connections, expires_at, notes)
           VALUES (?, ?, ?, ?, ?, ?)`
        ).bind(
          b.username, b.password, normalizeMac(b.mac_address || ""),
          Number(b.max_connections || 1), b.expires_at || "", b.notes || ""
        ).run();
        await addLog(db, "INFO", "USERS", `Yeni hesap eklendi: ${b.username}`);
        return json({ ok: true });
      }

      if (path.startsWith("/api/users/") && method === "DELETE") {
        const id = Number(path.split("/").pop());
        await db.prepare(`DELETE FROM users WHERE id = ?`).bind(id).run();
        return json({ ok: true });
      }

      // Kategoriler
      if (path === "/api/categories" && method === "GET") {
        const { results } = await db.prepare(`SELECT group_name AS name, COUNT(*) AS count FROM channels GROUP BY group_name ORDER BY count DESC`).all();
        return json({ categories: results || [] });
      }

      // DNS
      if (path === "/api/dns" && method === "GET") {
        const { results } = await db.prepare(`SELECT * FROM dns_hosts ORDER BY id DESC`).all();
        return json({ hosts: results || [] });
      }

      if (path === "/api/dns" && method === "POST") {
        const b = await req.json();
        const host = String(b.host || "").trim();
        let status = "HATA", latency = 0;
        const start = Date.now();
        try {
          const target = /^https?:\/\//i.test(host) ? host : `https://${host}`;
          const r = await fetch(target, { method: "HEAD" });
          latency = Date.now() - start;
          status = `HTTP ${r.status}`;
        } catch { latency = Date.now() - start; }
        await db.prepare(
          `INSERT INTO dns_hosts (host, label, last_status, last_latency_ms, last_checked)
           VALUES (?, ?, ?, ?, datetime('now'))
           ON CONFLICT(host) DO UPDATE SET last_status=excluded.last_status, last_latency_ms=excluded.last_latency_ms, last_checked=datetime('now')`
        ).bind(host, b.label || "", status, latency).run();
        return json({ ok: true, host, status, latency });
      }

      // Senkron
      if (path === "/api/sync" && method === "GET") {
        const { results } = await db.prepare(`SELECT * FROM sync_sources ORDER BY id DESC`).all();
        return json({ sources: results || [] });
      }
      if (path === "/api/sync" && method === "POST") {
        const b = await req.json();
        await db.prepare(`INSERT INTO sync_sources (name, url) VALUES (?, ?)`).bind(b.name || "Kaynak", b.url || "").run();
        return json({ ok: true });
      }

      // Ayarlar
      if (path === "/api/settings" && method === "GET") {
        return json({ settings: await getSettingsMap(db) });
      }
      if (path === "/api/settings" && method === "POST") {
        const b = await req.json();
        const batch = Object.entries(b).map(([k, v]) =>
          db.prepare(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`).bind(k, String(v))
        );
        if (batch.length) await db.batch(batch);
        return json({ ok: true });
      }

      // Loglar
      if (path === "/api/logs" && method === "GET") {
        const { results } = await db.prepare(`SELECT * FROM logs ORDER BY id DESC LIMIT 100`).all();
        return json({ logs: results || [] });
      }

      return json({ error: "API bulunamadı" }, 404);
    }

    // -------------------------------------------------------
    // G. PROFESYONEL DARK NOC YÖNETİM PANELİ
    // -------------------------------------------------------
    return new Response(adminHtml(), {
      headers: { "Content-Type": "text/html; charset=utf-8" }
    });
  }
};

// =========================================================
// 5. GÖMÜLÜ ADMİN PANEL (Modern Glass/NOC Dark UI)
// =========================================================
function adminHtml() {
  return `<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>popescu — Yönetim Paneli</title>
<style>
  :root {
    --bg: #050811;
    --sidebar: rgba(11, 17, 32, 0.92);
    --surface: rgba(17, 25, 44, 0.78);
    --surface-2: #1b2742;
    --border: rgba(148,163,184,.16);
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #3b82f6;
    --accent-soft: rgba(59,130,246,.16);
    --ok: #10b981;
    --ok-soft: rgba(16,185,129,.16);
    --warn: #f59e0b;
    --err: #ef4444;
    --err-soft: rgba(239,68,68,.16);
  }
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Inter', system-ui, -apple-system, sans-serif; }
  ::-webkit-scrollbar { width: 7px; height: 7px; }
  ::-webkit-scrollbar-track { background: #070b14; }
  ::-webkit-scrollbar-thumb { background: #263452; border-radius: 99px; }
  ::-webkit-scrollbar-thumb:hover { background: #3b82f6; }
  body {
    background:
      radial-gradient(circle at 85% 10%, rgba(59,130,246,0.14) 0%, transparent 40%),
      radial-gradient(circle at 15% 85%, rgba(16,185,129,0.09) 0%, transparent 40%),
      var(--bg);
    color: var(--text);
    min-height: 100vh;
    display: flex;
  }
  .hidden { display: none !important; }

  /* Sidebar */
  .sidebar { width: 256px; background: var(--sidebar); border-right: 1px solid var(--border); padding: 18px 14px; display: flex; flex-direction: column; gap: 4px; flex-shrink: 0; }
  .brand { display: flex; align-items: center; justify-content: space-between; padding: 10px 12px; margin-bottom: 10px; border-bottom: 1px solid var(--border); }
  .brand-title { font-size: 15px; font-weight: 800; letter-spacing: .3px; color: #fff; }
  .pill { font-size: 10px; font-weight: 700; padding: 3px 8px; border-radius: 99px; background: var(--ok-soft); color: var(--ok); border: 1px solid rgba(16,185,129,.3); }
  .nav-group { font-size: 10px; text-transform: uppercase; letter-spacing: .9px; color: #64748b; padding: 12px 12px 4px; font-weight: 700; }
  .nav-btn { background: transparent; border: 1px solid transparent; color: var(--muted); text-align: left; padding: 9px 12px; border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 500; transition: .15s; display: flex; align-items: center; gap: 10px; }
  .nav-btn:hover { background: var(--surface); color: #fff; }
  .nav-btn.active { background: var(--accent-soft); color: #60a5fa; border-color: rgba(59,130,246,.3); font-weight: 600; }

  /* Main */
  .main { flex: 1; padding: 24px 28px; overflow-y: auto; max-width: 1400px; }
  .topbar { display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px; }
  .topbar h2 { font-size: 20px; font-weight: 700; color: #fff; }
  .topbar-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }

  /* KPI Cards */
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 14px; margin-bottom: 20px; }
  .kpi { background: linear-gradient(145deg, rgba(23,33,56,.85) 0%, rgba(11,17,32,.9) 100%); backdrop-filter: blur(12px); border: 1px solid var(--border); border-radius: 14px; padding: 18px 20px; position: relative; overflow: hidden; transition: transform .2s, border-color .2s; box-shadow: 0 10px 25px -10px rgba(0,0,0,.45); }
  .kpi:hover { transform: translateY(-2px); border-color: rgba(96,165,250,.4); }
  .kpi::after { content: ''; position: absolute; top: 0; left: 0; right: 0; height: 2px; background: var(--accent); opacity: .6; }
  .kpi.ok::after { background: var(--ok); }
  .kpi.err::after { background: var(--err); }
  .kpi.warn::after { background: var(--warn); }
  .kpi .label { color: var(--muted); font-size: 12px; margin-bottom: 6px; font-weight: 500; }
  .kpi .val { font-size: 26px; font-weight: 800; color: #fff; }

  /* Cards & Forms */
  .card { background: var(--surface); backdrop-filter: blur(12px); border: 1px solid var(--border); border-radius: 14px; padding: 20px; margin-bottom: 18px; box-shadow: 0 12px 30px -12px rgba(0,0,0,.45); }
  .card h3 { font-size: 14px; font-weight: 600; color: #fff; margin-bottom: 12px; display: flex; align-items: center; justify-content: space-between; }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
  input, select, textarea { background: #0a101d; border: 1px solid var(--border); color: var(--text); padding: 9px 12px; border-radius: 8px; font-size: 13px; outline: none; transition: .15s; }
  input:focus, textarea:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
  button.btn { background: var(--accent); color: #fff; border: none; padding: 9px 14px; border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 600; transition: .15s; }
  button.btn:hover { filter: brightness(1.1); }
  button.btn.sec { background: var(--surface-2); border: 1px solid var(--border); color: var(--text); }
  button.btn.ok { background: var(--ok); color: #052e16; }
  button.btn.danger { background: var(--err-soft); color: #f87171; border: 1px solid rgba(239,68,68,.3); }
  code.endpoint { background: #070b14; border: 1px solid var(--border); padding: 7px 10px; border-radius: 6px; font-size: 12px; color: #93c5fd; word-break: break-all; flex: 1; }

  /* Tables */
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: .5px; background: rgba(15,23,42,.5); }
  tr:hover td { background: rgba(255,255,255,.02); }
  .badge-on { background: var(--ok-soft); color: var(--ok); padding: 3px 8px; border-radius: 99px; font-size: 11px; font-weight: 600; }
  .badge-off { background: var(--err-soft); color: #f87171; padding: 3px 8px; border-radius: 99px; font-size: 11px; font-weight: 600; }
  .badge-mac { background: var(--accent-soft); color: #60a5fa; padding: 3px 8px; border-radius: 6px; font-size: 11px; font-family: monospace; }

  /* Login */
  #loginScreen { position: fixed; inset: 0; background: radial-gradient(circle at center, #111f3d 0%, #070b14 60%); display: flex; align-items: center; justify-content: center; z-index: 99; }
  .login-box { background: rgba(15,23,42,0.88); backdrop-filter: blur(18px); border: 1px solid rgba(148,163,184,.2); padding: 38px 34px; border-radius: 18px; width: 360px; display: flex; flex-direction: column; gap: 15px; box-shadow: 0 25px 60px -15px rgba(0,0,0,.75); }
</style>
</head>
<body>

<div id="loginScreen">
  <div class="login-box">
    <div style="text-align:center">
      <div style="font-size:26px;font-weight:900;letter-spacing:1.2px;background:linear-gradient(90deg,#60a5fa,#a78bfa,#34d399);-webkit-background-clip:text;-webkit-text-fill-color:transparent">popescu</div>
    </div>
    <input id="loginUser" placeholder="Kullanıcı adı" value="admin">
    <input id="loginPass" type="password" placeholder="Parola" value="admin123">
    <button class="btn" onclick="doLogin()">Sisteme Giriş Yap</button>
    <div id="loginErr" style="color:#f87171;font-size:12px;text-align:center"></div>
  </div>
</div>

<aside class="sidebar">
  <div class="brand">
    <div class="brand-title" style="font-size:18px;letter-spacing:.8px;background:linear-gradient(90deg,#60a5fa,#a78bfa);-webkit-background-clip:text;-webkit-text-fill-color:transparent">popescu</div>
    <span class="pill">D1 LIVE</span>
  </div>

  <div class="nav-group">İzleme & Yayın</div>
  <button class="nav-btn active" onclick="openTab('dash', this)">📊 Genel Bakış</button>
  <button class="nav-btn" onclick="openTab('channels', this)">📡 Canlı Kanallar & Proxy</button>
  <button class="nav-btn" onclick="openTab('vod', this)">🎬 VOD Arşivi</button>
  <button class="nav-btn" onclick="openTab('m3u', this)">📄 M3U / M3U8 Üretici</button>

  <div class="nav-group">Protokoller & Aboneler</div>
  <button class="nav-btn" onclick="openTab('xtream', this)">🔑 Xtream Codes</button>
  <button class="nav-btn" onclick="openTab('stalker', this)">📺 Stalker / MAG (MAC)</button>

  <div class="nav-group">Altyapı & Sistem</div>
  <button class="nav-btn" onclick="openTab('cats', this)">🗂️ Kategoriler</button>
  <button class="nav-btn" onclick="openTab('dns', this)">🌐 DNS / IP Testi</button>
  <button class="nav-btn" onclick="openTab('sync', this)">🔄 Otomatik Senkron</button>
  <button class="nav-btn" onclick="openTab('settings', this)">⚙️ Gelişmiş Ayarlar</button>
  <button class="nav-btn" onclick="openTab('logs', this)">🧾 Sistem Raporları</button>

  <div style="margin-top:auto;padding-top:12px;border-top:1px solid var(--border)">
    <button class="nav-btn" style="color:#f87171;width:100%" onclick="doLogout()">🚪 Çıkış Yap</button>
  </div>
</aside>

<main class="main">
  <!-- DASHBOARD -->
  <section id="tab-dash">
    <div class="topbar">
      <div><h2>Genel Bakış</h2><div class="topbar-sub">Cloudflare D1 üzerinde gerçek zamanlı yayın ve abone durumu</div></div>
      <span class="pill">Sistem Çalışıyor</span>
    </div>
    <div class="grid">
      <div class="kpi"><div class="label">Toplam Canlı Kanal</div><div class="val" id="kTotal">0</div></div>
      <div class="kpi ok"><div class="label">Aktif Yayın</div><div class="val" id="kActive">0</div></div>
      <div class="kpi err"><div class="label">Pasif / Karantina</div><div class="val" id="kPassive">0</div></div>
      <div class="kpi warn"><div class="label">Xtream Hesabı</div><div class="val" id="kXtream">0</div></div>
      <div class="kpi"><div class="label">Stalker / MAC</div><div class="val" id="kMac">0</div></div>
      <div class="kpi"><div class="label">VOD İçerik</div><div class="val" id="kVod">0</div></div>
    </div>
    <div class="card">
      <h3>En Çok İzlenen Kanallar</h3>
      <table><thead><tr><th>Kanal Adı</th><th>Kategori</th><th>İzlenme</th></tr></thead><tbody id="topTable"></tbody></table>
    </div>
  </section>

  <!-- CHANNELS -->
  <section id="tab-channels" class="hidden">
    <div class="topbar"><div><h2>Canlı Kanallar & Proxy</h2><div class="topbar-sub">302 Direct yönlendirme ve sağlık taraması yönetimi</div></div></div>
    <div class="card">
      <div class="row">
        <input id="chSearch" placeholder="Kanal, URL veya kategori ara..." style="flex:1;min-width:220px" oninput="loadChannels(0)">
        <button class="btn sec" onclick="runHealth()">🩺 Sağlık Taraması</button>
        <button class="btn danger" onclick="bulkDelete()">🗑️ Seçilenleri Sil</button>
      </div>
      <div class="row">
        <input id="newChName" placeholder="Kanal Adı">
        <input id="newChUrl" placeholder="Ana Stream URL (http://...)" style="flex:1;min-width:220px">
        <input id="newChBackup" placeholder="Yedek URL (opsiyonel)">
        <input id="newChGroup" placeholder="Kategori" value="Genel" style="width:130px">
        <button class="btn ok" onclick="addChannel(0)">+ Ekle</button>
      </div>
      <table>
        <thead><tr><th><input type="checkbox" onclick="toggleAll(this)"></th><th>Durum</th><th>Kanal</th><th>Kategori</th><th>Son HTTP</th><th>İzlenme</th></tr></thead>
        <tbody id="chTable"></tbody>
      </table>
    </div>
  </section>

  <!-- VOD -->
  <section id="tab-vod" class="hidden">
    <div class="topbar"><div><h2>VOD Arşivi</h2><div class="topbar-sub">Film ve dizi akış kaynakları</div></div></div>
    <div class="card">
      <div class="row">
        <input id="newVodName" placeholder="Film / Dizi Adı">
        <input id="newVodUrl" placeholder="VOD URL" style="flex:1;min-width:240px">
        <input id="newVodGroup" placeholder="Kategori" value="Filmler">
        <button class="btn ok" onclick="addChannel(1)">+ VOD Ekle</button>
      </div>
      <table><thead><tr><th>Ad</th><th>Kategori</th><th>Kaynak URL</th></tr></thead><tbody id="vodTable"></tbody></table>
    </div>
  </section>

  <!-- M3U -->
  <section id="tab-m3u" class="hidden">
    <div class="topbar"><div><h2>M3U / M3U8 Üretici & İçe Aktarma</h2><div class="topbar-sub">Proxy (302 Direct) ve Doğrudan bağlantılar ile toplu liste aktarımı</div></div></div>
    <div class="card">
      <h3>Canlı Çıktı Bağlantıları</h3>
      <div class="row"><code class="endpoint" id="m3uProxyUrl"></code><button class="btn sec" onclick="copyText('m3uProxyUrl')">Kopyala</button></div>
      <div class="row"><code class="endpoint" id="m3uDirectUrl"></code><button class="btn sec" onclick="copyText('m3uDirectUrl')">Kopyala</button></div>
    </div>
    <div class="card">
      <h3>M3U URL veya Metinden İçe Aktar (Maks. 2000 Kanal)</h3>
      <div class="row">
        <input id="m3uImportUrl" placeholder="https://ornek.com/liste.m3u" style="flex:1">
        <label style="font-size:12px;color:var(--muted)"><input type="checkbox" id="m3uClean" checked> İsimleri temizle (HD/FHD/TR)</label>
        <button class="btn" onclick="importM3U()">İçe Aktar</button>
      </div>
      <textarea id="m3uImportText" rows="5" style="width:100%" placeholder="Veya #EXTM3U içeriğini buraya yapıştırın..."></textarea>
    </div>
  </section>

  <!-- XTREAM CODES -->
  <section id="tab-xtream" class="hidden">
    <div class="topbar"><div><h2>Xtream Codes Yönetimi</h2><div class="topbar-sub">player_api.php ve get.php uyumlu kullanıcı hesapları</div></div></div>
    <div class="card">
      <h3>Xtream Sunucu Bilgileri</h3>
      <div class="row"><code class="endpoint" id="xtServerUrl"></code><button class="btn sec" onclick="copyText('xtServerUrl')">Kopyala</button></div>
      <div class="row"><code class="endpoint" id="xtApiUrl"></code><button class="btn sec" onclick="copyText('xtApiUrl')">Kopyala</button></div>
    </div>
    <div class="card">
      <h3>Yeni Xtream Kullanıcısı Oluştur</h3>
      <div class="row">
        <input id="xtUser" placeholder="Kullanıcı adı">
        <input id="xtPass" placeholder="Parola">
        <input id="xtMax" type="number" value="1" min="1" style="width:90px" title="Maks. bağlantı">
        <input id="xtExp" type="date">
        <button class="btn ok" onclick="addXtreamUser()">+ Oluştur</button>
      </div>
      <table>
        <thead><tr><th>Kullanıcı</th><th>Parola</th><th>Limit</th><th>Bitiş</th><th>Hızlı Bağlantı</th><th>İşlem</th></tr></thead>
        <tbody id="xtTable"></tbody>
      </table>
    </div>
  </section>

  <!-- STALKER / MAG -->
  <section id="tab-stalker" class="hidden">
    <div class="topbar"><div><h2>Stalker / MAG (MAC) Portal</h2><div class="topbar-sub">Dreamstar Master ve MAG kutular için MAC yetkilendirme merkezi</div></div></div>
    <div class="card">
      <h3>Portal Bağlantı Adresleri</h3>
      <div class="row"><code class="endpoint" id="stPortalUrl1"></code><button class="btn sec" onclick="copyText('stPortalUrl1')">Kopyala</button></div>
      <div class="row"><code class="endpoint" id="stPortalUrl2"></code><button class="btn sec" onclick="copyText('stPortalUrl2')">Kopyala</button></div>
    </div>
    <div class="card">
      <h3>Yeni MAC Cihazı Ekle</h3>
      <div class="row">
        <input id="macAddr" placeholder="00:1A:79:XX:XX:XX" style="min-width:200px">
        <input id="macNote" placeholder="Cihaz / Kişi Notu (ör. Dreamstar Master)">
        <input id="macExp" type="date">
        <button class="btn ok" onclick="addMacUser()">+ MAC Ekle</button>
      </div>
      <table>
        <thead><tr><th>MAC Adresi</th><th>Not / Cihaz</th><th>Bitiş</th><th>Durum</th><th>İşlem</th></tr></thead>
        <tbody id="macTable"></tbody>
      </table>
    </div>
  </section>

  <!-- CATEGORIES -->
  <section id="tab-cats" class="hidden">
    <div class="topbar"><div><h2>Kategori Yöneticisi</h2></div></div>
    <div class="card"><table><thead><tr><th>Kategori</th><th>Kanal Sayısı</th></tr></thead><tbody id="catsTable"></tbody></table></div>
  </section>

  <!-- DNS -->
  <section id="tab-dns" class="hidden">
    <div class="topbar"><div><h2>DNS / IP Testi ve Doğrulama</h2></div></div>
    <div class="card">
      <div class="row">
        <input id="dnsHost" placeholder="ornek.dns.com" style="min-width:240px">
        <input id="dnsLabel" placeholder="Etiket">
        <button class="btn" onclick="testDns()">Test Et & Kaydet</button>
      </div>
      <table><thead><tr><th>Host</th><th>Etiket</th><th>Durum</th><th>Gecikme</th><th>Son Kontrol</th></tr></thead><tbody id="dnsTable"></tbody></table>
    </div>
  </section>

  <!-- SYNC -->
  <section id="tab-sync" class="hidden">
    <div class="topbar"><div><h2>Otomatik Senkron Kaynakları</h2></div></div>
    <div class="card">
      <div class="row">
        <input id="syncName" placeholder="Kaynak adı">
        <input id="syncUrl" placeholder="M3U URL" style="flex:1">
        <button class="btn ok" onclick="addSync()">Kaydet</button>
      </div>
      <table><thead><tr><th>Ad</th><th>URL</th><th>Durum</th></tr></thead><tbody id="syncTable"></tbody></table>
    </div>
  </section>

  <!-- SETTINGS -->
  <section id="tab-settings" class="hidden">
    <div class="topbar"><div><h2>Gelişmiş Yönetim Ayarları</h2></div></div>
    <div class="card" style="display:flex;flex-direction:column;gap:12px;max-width:540px">
      <label style="font-size:12px;color:var(--muted)">Varsayılan User-Agent<input id="setUA" style="width:100%;margin-top:4px"></label>
      <label style="font-size:12px;color:var(--muted)">Varsayılan Referer<input id="setRef" style="width:100%;margin-top:4px"></label>
      <label style="font-size:12px;color:var(--muted)">Admin Kullanıcı Adı<input id="setAdminU" style="width:100%;margin-top:4px"></label>
      <label style="font-size:12px;color:var(--muted)">Admin Parola<input id="setAdminP" type="password" style="width:100%;margin-top:4px"></label>
      <button class="btn ok" onclick="saveSettings()">Ayarları Kaydet</button>
    </div>
  </section>

  <!-- LOGS -->
  <section id="tab-logs" class="hidden">
    <div class="topbar"><div><h2>Akıllı Sistem Raporları & Loglar</h2></div></div>
    <div class="card"><table><thead><tr><th>Zaman</th><th>Seviye</th><th>Modül</th><th>Mesaj</th></tr></thead><tbody id="logsTable"></tbody></table></div>
  </section>
</main>

<script>
const api = async (url, opt = {}) => {
  const r = await fetch(url, { headers: { 'Content-Type': 'application/json' }, ...opt });
  if (r.status === 401 && url !== '/api/login') {
    document.getElementById('loginScreen').classList.remove('hidden');
    throw new Error('Unauthorized');
  }
  return r.json();
};

async function doLogin() {
  const res = await api('/api/login', {
    method: 'POST',
    body: JSON.stringify({
      username: document.getElementById('loginUser').value,
      password: document.getElementById('loginPass').value
    })
  }).catch(() => ({ ok: false, error: 'Giriş başarısız' }));
  if (res.ok) {
    document.getElementById('loginScreen').classList.add('hidden');
    initPanel();
  } else {
    document.getElementById('loginErr').innerText = res.error || 'Hata';
  }
}

async function doLogout() {
  await api('/api/logout', { method: 'POST' });
  location.reload();
}

function openTab(name, btn) {
  document.querySelectorAll('main section').forEach(s => s.classList.add('hidden'));
  document.getElementById('tab-' + name).classList.remove('hidden');
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  if (name === 'dash') loadDash();
  if (name === 'channels') loadChannels(0);
  if (name === 'vod') loadChannels(1);
  if (name === 'xtream' || name === 'stalker') loadUsers();
  if (name === 'cats') loadCats();
  if (name === 'dns') loadDns();
  if (name === 'sync') loadSync();
  if (name === 'settings') loadSettings();
  if (name === 'logs') loadLogs();
}

async function loadDash() {
  const d = await api('/api/stats');
  document.getElementById('kTotal').innerText = d.total;
  document.getElementById('kActive').innerText = d.active;
  document.getElementById('kPassive').innerText = d.passive;
  document.getElementById('kVod').innerText = d.vod;
  document.getElementById('kXtream').innerText = d.xtreamUsers;
  document.getElementById('kMac').innerText = d.macUsers;
  document.getElementById('topTable').innerHTML = (d.topChannels || [])
    .map(c => \`<tr><td>\${c.name}</td><td>\${c.group_name}</td><td>\${c.views}</td></tr>\`).join('');
}

async function loadChannels(isVod) {
  const q = isVod ? '' : document.getElementById('chSearch').value;
  const d = await api(\`/api/channels?vod=\${isVod}&q=\${encodeURIComponent(q)}\`);
  if (isVod) {
    document.getElementById('vodTable').innerHTML = (d.channels || [])
      .map(c => \`<tr><td>\${c.name}</td><td>\${c.group_name}</td><td style="color:var(--muted);font-size:12px">\${c.stream_url}</td></tr>\`).join('');
  } else {
    document.getElementById('chTable').innerHTML = (d.channels || [])
      .map(c => \`<tr>
        <td><input type="checkbox" class="ch-chk" value="\${c.id}"></td>
        <td><span class="\${c.is_active ? 'badge-on' : 'badge-off'}">\${c.is_active ? 'Aktif' : 'Pasif'}</span></td>
        <td>\${c.name}</td><td>\${c.group_name}</td><td>\${c.last_status || '-'}</td><td>\${c.views}</td>
      </tr>\`).join('');
  }
}

async function addChannel(isVod) {
  const body = isVod
    ? { name: document.getElementById('newVodName').value, stream_url: document.getElementById('newVodUrl').value, group_name: document.getElementById('newVodGroup').value, is_vod: 1 }
    : { name: document.getElementById('newChName').value, stream_url: document.getElementById('newChUrl').value, backup_url: document.getElementById('newChBackup').value, group_name: document.getElementById('newChGroup').value, is_vod: 0 };
  await api('/api/channels', { method: 'POST', body: JSON.stringify(body) });
  loadChannels(isVod);
}

function toggleAll(m) { document.querySelectorAll('.ch-chk').forEach(c => c.checked = m.checked); }

async function bulkDelete() {
  const ids = Array.from(document.querySelectorAll('.ch-chk:checked')).map(c => Number(c.value));
  if (!ids.length || !confirm(ids.length + ' kanal silinsin mi?')) return;
  await api('/api/channels/bulk-delete', { method: 'POST', body: JSON.stringify({ ids }) });
  loadChannels(0);
}

async function runHealth() {
  const d = await api('/api/channels/health-check', { method: 'POST' });
  alert(\`Tarama bitti: \${d.okCount} aktif, \${d.failCount} hatalı\`);
  loadChannels(0);
}

async function importM3U() {
  const d = await api('/api/import-m3u', {
    method: 'POST',
    body: JSON.stringify({
      url: document.getElementById('m3uImportUrl').value.trim(),
      content: document.getElementById('m3uImportText').value.trim(),
      cleanNames: document.getElementById('m3uClean').checked
    })
  });
  if (!d.ok) {
    alert('Hata: ' + (d.error || 'Kanallar aktarılamadı'));
    return;
  }
  alert(d.imported + ' kanal başarıyla aktarıldı.');
  loadChannels(0);
}

async function loadUsers() {
  const d = await api('/api/users');
  const list = d.users || [];
  document.getElementById('xtTable').innerHTML = list
    .filter(u => u.username && u.password)
    .map(u => \`<tr>
      <td><b>\${u.username}</b></td><td>\${u.password}</td><td>\${u.max_connections || 1}</td>
      <td>\${u.expires_at || 'Süresiz'}</td>
      <td><button class="btn sec" onclick="navigator.clipboard.writeText(location.origin+'/get.php?username=\${u.username}&password=\${u.password}')">M3U Kopyala</button></td>
      <td><button class="btn danger" onclick="delUser(\${u.id})">Sil</button></td>
    </tr>\`).join('');

  document.getElementById('macTable').innerHTML = list
    .filter(u => u.mac_address)
    .map(u => \`<tr>
      <td><span class="badge-mac">\${u.mac_address}</span></td><td>\${u.notes || '-'}</td>
      <td>\${u.expires_at || 'Süresiz'}</td><td><span class="badge-on">Aktif</span></td>
      <td><button class="btn danger" onclick="delUser(\${u.id})">Sil</button></td>
    </tr>\`).join('');
}

async function addXtreamUser() {
  await api('/api/users', {
    method: 'POST',
    body: JSON.stringify({
      username: document.getElementById('xtUser').value,
      password: document.getElementById('xtPass').value,
      max_connections: Number(document.getElementById('xtMax').value || 1),
      expires_at: document.getElementById('xtExp').value
    })
  });
  loadUsers();
}

async function addMacUser() {
  const mac = document.getElementById('macAddr').value.trim();
  if (!mac) return alert('MAC adresi girin');
  await api('/api/users', {
    method: 'POST',
    body: JSON.stringify({
      username: 'mac_' + mac.replace(/:/g, '').slice(-6),
      password: Math.random().toString(36).slice(-8),
      mac_address: mac,
      notes: document.getElementById('macNote').value,
      expires_at: document.getElementById('macExp').value
    })
  });
  loadUsers();
}

async function delUser(id) { await api('/api/users/' + id, { method: 'DELETE' }); loadUsers(); }

async function loadCats() {
  const d = await api('/api/categories');
  document.getElementById('catsTable').innerHTML = (d.categories || []).map(c => \`<tr><td>\${c.name}</td><td>\${c.count}</td></tr>\`).join('');
}

async function loadDns() {
  const d = await api('/api/dns');
  document.getElementById('dnsTable').innerHTML = (d.hosts || []).map(h => \`<tr><td>\${h.host}</td><td>\${h.label}</td><td>\${h.last_status}</td><td>\${h.last_latency_ms} ms</td><td>\${h.last_checked}</td></tr>\`).join('');
}

async function testDns() {
  await api('/api/dns', { method: 'POST', body: JSON.stringify({ host: document.getElementById('dnsHost').value, label: document.getElementById('dnsLabel').value }) });
  loadDns();
}

async function loadSync() {
  const d = await api('/api/sync');
  document.getElementById('syncTable').innerHTML = (d.sources || []).map(s => \`<tr><td>\${s.name}</td><td>\${s.url}</td><td><span class="badge-on">Aktif</span></td></tr>\`).join('');
}

async function addSync() {
  await api('/api/sync', { method: 'POST', body: JSON.stringify({ name: document.getElementById('syncName').value, url: document.getElementById('syncUrl').value }) });
  loadSync();
}

async function loadSettings() {
  const d = await api('/api/settings');
  const s = d.settings || {};
  document.getElementById('setUA').value = s.global_user_agent || '';
  document.getElementById('setRef').value = s.global_referer || '';
  document.getElementById('setAdminU').value = s.admin_user || 'admin';
  document.getElementById('setAdminP').value = s.admin_pass || '';
}

async function saveSettings() {
  await api('/api/settings', {
    method: 'POST',
    body: JSON.stringify({
      global_user_agent: document.getElementById('setUA').value,
      global_referer: document.getElementById('setRef').value,
      admin_user: document.getElementById('setAdminU').value,
      admin_pass: document.getElementById('setAdminP').value
    })
  });
  alert('Ayarlar kaydedildi.');
}

async function loadLogs() {
  const d = await api('/api/logs');
  document.getElementById('logsTable').innerHTML = (d.logs || []).map(l => \`<tr><td>\${l.created_at}</td><td>\${l.level}</td><td>\${l.module}</td><td>\${l.message}</td></tr>\`).join('');
}

function copyText(id) {
  navigator.clipboard.writeText(document.getElementById(id).innerText);
  alert('Kopyalandı');
}

function initPanel() {
  const o = location.origin;
  document.getElementById('m3uProxyUrl').innerText = o + '/playlist.m3u';
  document.getElementById('m3uDirectUrl').innerText = o + '/playlist.m3u?direct=1';
  document.getElementById('xtServerUrl').innerText = o;
  document.getElementById('xtApiUrl').innerText = o + '/player_api.php?username=USER&password=PASS';
  document.getElementById('stPortalUrl1').innerText = o + '/c/portal.php';
  document.getElementById('stPortalUrl2').innerText = o + '/stalker_portal/server/load.php';
  loadDash();
}

api('/api/stats').then(() => {
  document.getElementById('loginScreen').classList.add('hidden');
  initPanel();
}).catch(() => {});
</script>
</body>
</html>`;
}
