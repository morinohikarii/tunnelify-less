/* Tunnelify Panel — serverless (Cloudflare Workers + D1).
 * Clean-room implementation of the panel concept. No dependencies,
 * no build step: `wrangler deploy` with your own Cloudflare account.
 * MIT licensed. See README.md.
 *
 * Free-tier limits this code is aware of (Workers free plan):
 *   100,000 requests/day, D1 5M reads/day, D1 100K writes/day.
 * The dashboard tracks the Worker's own request + D1 counters and
 * warns above 80%. These are our own bookkeeping, not Cloudflare's
 * authoritative numbers.
 */

import { qrcodegen } from "./qrcodegen.js";
import { UI_HTML } from "./ui.js";

export const VERSION = "0.2.0";
export const FREE_LIMITS = {
  requestsPerDay: 100000,
  d1ReadsPerDay: 5000000,
  d1WritesPerDay: 100000,
};
export const EMAIL_RE = /^[A-Za-z0-9._@-]{3,64}$/;
export const PROTOCOLS = ["vless", "trojan", "ss"];

/* Well-known Cloudflare Anycast IPs (recommended clean IPs). */
export const CLEAN_IPS = [
  "104.16.0.1", "104.16.1.1", "104.16.2.1", "104.17.0.1", "104.18.0.1",
  "104.19.0.1", "104.20.0.1", "104.21.0.1", "104.22.0.1", "104.24.0.1",
  "104.25.0.1", "104.26.0.1", "104.27.0.1", "104.28.0.1", "104.28.1.1",
  "104.28.3.1", "172.64.0.1", "172.64.32.1", "172.67.0.1", "172.67.32.1",
  "188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1",
  "190.93.240.1", "190.93.241.1", "197.234.240.1", "141.101.64.1",
  "141.101.65.1", "141.101.96.1", "141.101.97.1",
];

/* Cloudflare-fronted hostnames used by the in-browser latency test. */
export const FRONTED_HOSTS = [
  "www.cloudflare.com",
  "cdnjs.cloudflare.com",
  "one.one.one.one",
  "blog.cloudflare.com",
  "developers.cloudflare.com",
];

/* ---------------- pure helpers (exported for tests) ---------------- */

export function todayStr(d = new Date()) {
  return d.toISOString().slice(0, 10);
}

export function validateUserInput(email, gb, days) {
  if (typeof email !== "string" || !EMAIL_RE.test(email)) {
    return "email must be 3-64 chars: letters, digits, . _ @ -";
  }
  gb = Number(gb);
  if (!Number.isInteger(gb) || gb < 0 || gb > 10000) {
    return "gb must be 0-10000";
  }
  days = Number(days);
  if (!Number.isInteger(days) || days < 1 || days > 3650) {
    return "days must be 1-3650";
  }
  return null;
}

export function isExpired(user, now = Date.now()) {
  return user.expiry_ms <= now;
}

/* Remaining bytes, or null for unlimited. */
export function remainingBytes(user) {
  if (!user.gb_limit_bytes) return null;
  return Math.max(0, user.gb_limit_bytes - user.used_bytes);
}

export function b64encode(str) {
  return btoa(str);
}

export function b64urlEncode(str) {
  return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function buildVlessLink(u, host, opts = {}) {
  const addr = opts.cleanIp || host;
  const path = encodeURIComponent(opts.wsPath || "/vless");
  const name = encodeURIComponent(u.email);
  return `vless://${u.uuid}@${addr}:443?encryption=none&security=tls&sni=${host}&type=ws&path=${path}#${name}`;
}

export function buildTrojanLink(u, host, opts = {}) {
  const addr = opts.cleanIp || host;
  const path = encodeURIComponent(opts.wsPath || "/vless");
  const name = encodeURIComponent(u.email);
  return `trojan://${u.uuid}@${addr}:443?security=tls&sni=${host}&type=ws&path=${path}#${name}`;
}

export function buildSsLink(u, host, opts = {}) {
  const addr = opts.cleanIp || host;
  const name = encodeURIComponent(u.email);
  const creds = b64urlEncode(`aes-256-gcm:${u.uuid}`);
  return `ss://${creds}@${addr}:443#${name}`;
}

export function buildLink(u, host, opts = {}) {
  if (u.protocol === "trojan") return buildTrojanLink(u, host, opts);
  if (u.protocol === "ss") return buildSsLink(u, host, opts);
  return buildVlessLink(u, host, opts);
}

export function subUserinfo(u) {
  const expire = Math.floor(u.expiry_ms / 1000);
  return `upload=0; download=${u.used_bytes}; total=${u.gb_limit_bytes}; expire=${expire}`;
}

export function buildClashYaml(u, info) {
  const name = u.email.replace(/"/g, "");
  let head;
  if (u.protocol === "trojan") {
    head = `  - name: "${name}"\n    type: trojan\n    server: ${info.addr}\n    port: 443\n    password: ${u.uuid}\n`;
  } else if (u.protocol === "ss") {
    head = `  - name: "${name}"\n    type: ss\n    server: ${info.addr}\n    port: 443\n    cipher: aes-256-gcm\n    password: ${u.uuid}\n    plugin: v2ray-plugin\n    plugin-opts:\n      mode: websocket\n      tls: true\n      host: ${info.host}\n      path: ${info.path}\n`;
  } else {
    head = `  - name: "${name}"\n    type: vless\n    server: ${info.addr}\n    port: 443\n    uuid: ${u.uuid}\n`;
  }
  const tlsWs = `    tls: true\n    servername: ${info.host}\n    network: ws\n    ws-opts:\n      path: ${info.path}\n`;
  const tail = `proxy-groups:\n  - name: "PROXY"\n    type: select\n    proxies:\n      - "${name}"\nrules:\n  - MATCH,PROXY\n`;
  return "proxies:\n" + head + (u.protocol === "ss" ? "" : tlsWs) + tail;
}

export function buildSingboxJson(u, info) {
  const tag = u.email;
  let ob;
  if (u.protocol === "trojan") {
    ob = { type: "trojan", tag, server: info.addr, server_port: 443,
      password: u.uuid, tls: { enabled: true, server_name: info.host },
      transport: { type: "ws", path: info.path } };
  } else if (u.protocol === "ss") {
    ob = { type: "shadowsocks", tag, server: info.addr, server_port: 443,
      method: "aes-256-gcm", password: u.uuid, plugin: "v2ray-plugin",
      plugin_options: "mode=websocket;tls;host=" + info.host + ";path=" + info.path };
  } else {
    ob = { type: "vless", tag, server: info.addr, server_port: 443,
      uuid: u.uuid, tls: { enabled: true, server_name: info.host },
      transport: { type: "ws", path: info.path } };
  }
  return JSON.stringify({
    outbounds: [ob, { type: "direct", tag: "direct" }],
    route: { rules: [{ outbound: tag }] },
  }, null, 2);
}

export function quotaStatus(stats) {
  const reqPct = Math.round((100 * stats.requests) / FREE_LIMITS.requestsPerDay);
  const readPct = Math.round((100 * stats.d1_reads) / FREE_LIMITS.d1ReadsPerDay);
  const writePct = Math.round((100 * stats.d1_writes) / FREE_LIMITS.d1WritesPerDay);
  const warnings = [];
  if (reqPct >= 80) warnings.push(`requests ${reqPct}% of daily 100k limit`);
  if (readPct >= 80) warnings.push(`D1 reads ${readPct}% of daily 5M limit`);
  if (writePct >= 80) warnings.push(`D1 writes ${writePct}% of daily 100k limit`);
  return {
    date: stats.date,
    requests: stats.requests,
    requestsLimit: FREE_LIMITS.requestsPerDay,
    requestsPct: reqPct,
    d1Reads: stats.d1_reads,
    d1ReadsLimit: FREE_LIMITS.d1ReadsPerDay,
    d1ReadsPct: readPct,
    d1Writes: stats.d1_writes,
    d1WritesLimit: FREE_LIMITS.d1WritesPerDay,
    d1WritesPct: writePct,
    warnings,
  };
}

export async function sha256Hex(text) {
  const buf = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function hashPassword(password, salt) {
  return sha256Hex(salt + ":" + password);
}

export function randomHex(nBytes) {
  const a = new Uint8Array(nBytes);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/* ---------------- D1 layer ---------------- */

/* Wraps a D1 binding and counts the reads/writes this request performs,
 * so the quota sentinel reports real numbers (our own bookkeeping). */
export class MeteredDb {
  constructor(db) {
    this.db = db;
    this.reads = 0;
    this.writes = 0;
  }
  prepare(sql) {
    const stmt = this.db.prepare(sql);
    const self = this;
    const wrap = (s) => ({
      async first() { self.reads++; return s.first(); },
      async all() { self.reads++; return s.all(); },
      async run() { self.writes++; return s.run(); },
    });
    return {
      bind(...args) { return wrap(stmt.bind(...args)); },
      async first() { self.reads++; return stmt.first(); },
      async all() { self.reads++; return stmt.all(); },
      async run() { self.writes++; return stmt.run(); },
    };
  }
}

async function getSetting(mdb, key) {
  const row = await mdb.prepare(
    "SELECT value FROM settings WHERE key = ?").bind(key).first();
  return row ? row.value : null;
}

async function setSetting(mdb, key, value) {
  await mdb.prepare(
    "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)")
    .bind(key, value).run();
}

async function getSettings(mdb) {
  const out = {};
  for (const k of ["custom_domain", "ws_path", "clean_ip"]) {
    out[k] = (await getSetting(mdb, k)) || "";
  }
  return out;
}

async function getTodayStats(mdb, date) {
  const row = await mdb.prepare(
    "SELECT * FROM daily_stats WHERE date = ?").bind(date).first();
  return row || { date, requests: 0, d1_reads: 0, d1_writes: 0 };
}

/* Adds this request to today's counters. meter.reads already includes
 * the read below; meter.writes gets +1 for the replace write itself. */
async function recordUsage(mdb, date, meter) {
  const cur = await getTodayStats(mdb, date);
  const next = {
    date,
    requests: cur.requests + 1,
    d1_reads: cur.d1_reads + meter.reads,
    d1_writes: cur.d1_writes + meter.writes + 1,
  };
  await mdb.prepare(
    "INSERT OR REPLACE INTO daily_stats (date, requests, d1_reads, d1_writes) VALUES (?, ?, ?, ?)")
    .bind(next.date, next.requests, next.d1_reads, next.d1_writes).run();
  return next;
}

function normUser(u) {
  return u ? { ...u, enabled: !!u.enabled } : u;
}

async function listUsers(mdb) {
  const r = await mdb.prepare(
    "SELECT * FROM users ORDER BY created_ms DESC").all();
  return (r.results || []).map(normUser);
}

async function getUserById(mdb, id) {
  const row = await mdb.prepare(
    "SELECT * FROM users WHERE id = ?").bind(id).first();
  return normUser(row);
}

async function getUserByEmail(mdb, email) {
  const row = await mdb.prepare(
    "SELECT * FROM users WHERE email = ?").bind(email).first();
  return normUser(row);
}

async function getUserBySubToken(mdb, token) {
  const row = await mdb.prepare(
    "SELECT * FROM users WHERE sub_token = ?").bind(token).first();
  return normUser(row);
}

async function insertUser(mdb, u) {
  await mdb.prepare(
    "INSERT INTO users (id, email, uuid, protocol, gb_limit_bytes, used_bytes, expiry_ms, enabled, created_ms, sub_token) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(u.id, u.email, u.uuid, u.protocol, u.gb_limit_bytes,
      u.used_bytes, u.expiry_ms, u.enabled ? 1 : 0, u.created_ms,
      u.sub_token).run();
}

/* ---------------- auth ---------------- */

async function getSession(mdb) {
  const raw = await getSetting(mdb, "session");
  if (!raw) return null;
  try {
    const s = JSON.parse(raw);
    return s.expires_ms > Date.now() ? s : null;
  } catch {
    return null;
  }
}

async function authOk(request, mdb) {
  const session = await getSession(mdb);
  if (!session) return false;
  const cookie = request.headers.get("Cookie") || "";
  const m = cookie.match(/(?:^|;\s*)tp_token=([^;]+)/);
  const token = m ? m[1] : null;
  const auth = request.headers.get("Authorization") || "";
  const bearer = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  return token === session.token || bearer === session.token;
}

function sessionCookie(token, url) {
  const secure = url.protocol === "https:" ? "; Secure" : "";
  return `tp_token=${token}; HttpOnly; Path=/; Max-Age=86400; SameSite=Lax${secure}`;
}

async function newSession(mdb) {
  const token = crypto.randomUUID();
  await setSetting(mdb, "session", JSON.stringify({
    token, expires_ms: Date.now() + 86400000,
  }));
  return token;
}

function json(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

/* ---------------- handlers ---------------- */

async function handleSetup(request, mdb, url) {
  if (await getSetting(mdb, "admin_hash")) {
    return json({ error: "already set up" }, 400);
  }
  const body = await readJson(request);
  const pw = (body && body.password) || "";
  if (pw.length < 8) {
    return json({ error: "password must be at least 8 characters" }, 400);
  }
  const salt = randomHex(8);
  await setSetting(mdb, "admin_salt", salt);
  await setSetting(mdb, "admin_hash", await hashPassword(pw, salt));
  const token = await newSession(mdb);
  return json({ token }, 200,
    { "Set-Cookie": sessionCookie(token, url) });
}

async function handleLogin(request, mdb, url) {
  const hash = await getSetting(mdb, "admin_hash");
  if (!hash) return json({ error: "setup needed" }, 400);
  const body = await readJson(request);
  const salt = (await getSetting(mdb, "admin_salt")) || "";
  const ok = (await hashPassword((body && body.password) || "", salt)) === hash;
  if (!ok) return json({ error: "wrong password" }, 401);
  const token = await newSession(mdb);
  return json({ token }, 200,
    { "Set-Cookie": sessionCookie(token, url) });
}

async function handleChangePassword(request, mdb) {
  const body = await readJson(request);
  if (!body) return json({ error: "bad json" }, 400);
  const salt = (await getSetting(mdb, "admin_salt")) || "";
  const hash = await getSetting(mdb, "admin_hash");
  if ((await hashPassword(body.current || "", salt)) !== hash) {
    return json({ error: "wrong current password" }, 401);
  }
  if (String(body.next || "").length < 8) {
    return json({ error: "password must be at least 8 characters" }, 400);
  }
  const nsalt = randomHex(8);
  await setSetting(mdb, "admin_salt", nsalt);
  await setSetting(mdb, "admin_hash", await hashPassword(body.next, nsalt));
  await setSetting(mdb, "session", "");
  return json({ ok: true });
}

async function linkInfo(request, mdb) {
  const s = await getSettings(mdb);
  const host = s.custom_domain || new URL(request.url).host;
  return {
    host,
    addr: s.clean_ip || host,
    path: s.ws_path || "/vless",
    cleanIp: s.clean_ip || "",
  };
}

async function handleStatus(mdb, date) {
  const users = await listUsers(mdb);
  const stats = await getTodayStats(mdb, date);
  const used = users.reduce((a, u) => a + (u.used_bytes || 0), 0);
  return json({
    demo: false,
    version: VERSION,
    users: { count: users.length, usedBytes: used },
    quota: quotaStatus(stats),
  });
}

async function handleListUsers(request, mdb) {
  const users = await listUsers(mdb);
  const info = await linkInfo(request, mdb);
  const now = Date.now();
  return json({
    users: users.map((u) => ({
      ...u,
      expired: isExpired(u, now),
      remainingBytes: remainingBytes(u),
      link: buildLink(u, info.host, { wsPath: info.path, cleanIp: info.cleanIp }),
    })),
  });
}

async function handleCreateUser(request, mdb) {
  const body = await readJson(request);
  if (!body) return json({ error: "bad json" }, 400);
  const err = validateUserInput(body.email, body.gb, body.days);
  if (err) return json({ error: err }, 400);
  const protocol = PROTOCOLS.includes(body.protocol) ? body.protocol : "vless";
  if (await getUserByEmail(mdb, body.email)) {
    return json({ error: "email already exists" }, 400);
  }
  const now = Date.now();
  const u = {
    id: crypto.randomUUID(),
    email: body.email,
    uuid: crypto.randomUUID(),
    protocol,
    gb_limit_bytes: Number(body.gb) * 1073741824,
    used_bytes: 0,
    expiry_ms: now + Number(body.days) * 86400000,
    enabled: 1,
    created_ms: now,
    sub_token: randomHex(8),
  };
  await insertUser(mdb, u);
  const info = await linkInfo(request, mdb);
  return json({
    user: {
      ...normUser(u),
      expired: false,
      remainingBytes: remainingBytes(u),
      link: buildLink(u, info.host, { wsPath: info.path, cleanIp: info.cleanIp }),
    },
  }, 201);
}

async function handleUserAction(request, mdb, id, action) {
  const u = await getUserById(mdb, id);
  if (!u) return json({ error: "not found" }, 404);
  if (action === "toggle") {
    await mdb.prepare("UPDATE users SET enabled = ? WHERE id = ?")
      .bind(u.enabled ? 0 : 1, id).run();
  } else if (action === "extend") {
    const body = await readJson(request);
    const d = Number(body && body.days);
    if (!Number.isInteger(d) || d < 1 || d > 3650) {
      return json({ error: "days must be 1-3650" }, 400);
    }
    const base = Math.max(u.expiry_ms, Date.now());
    await mdb.prepare("UPDATE users SET expiry_ms = ? WHERE id = ?")
      .bind(base + d * 86400000, id).run();
  } else if (action === "reset") {
    await mdb.prepare("UPDATE users SET used_bytes = 0 WHERE id = ?")
      .bind(id).run();
  } else if (action === "delete") {
    await mdb.prepare("DELETE FROM users WHERE id = ?").bind(id).run();
    return json({ ok: true });
  } else {
    return json({ error: "unknown action" }, 400);
  }
  return json({ ok: true });
}

async function handleSettings(request, mdb) {
  if (request.method === "GET") {
    return json(await getSettings(mdb));
  }
  const body = await readJson(request);
  if (!body) return json({ error: "bad json" }, 400);
  const next = {
    custom_domain: String(body.custom_domain || "").trim(),
    ws_path: String(body.ws_path || "/vless").trim() || "/vless",
    clean_ip: String(body.clean_ip || "").trim(),
  };
  if (!next.ws_path.startsWith("/")) next.ws_path = "/" + next.ws_path;
  for (const [k, v] of Object.entries(next)) {
    await setSetting(mdb, k, v);
  }
  return json({ ok: true, settings: next });
}

async function handleSub(request, mdb, token) {
  const u = await getUserBySubToken(mdb, token);
  const now = Date.now();
  if (!u) return new Response("not found", { status: 404 });
  if (!u.enabled || isExpired(u, now)) {
    return new Response("subscription expired or disabled", { status: 403 });
  }
  const info = await linkInfo(request, mdb);
  const link = buildLink(u, info.host, { wsPath: info.path, cleanIp: info.cleanIp });
  const format = new URL(request.url).searchParams.get("format") || "";
  let body;
  let ctype;
  if (format === "clash") {
    body = buildClashYaml(u, info);
    ctype = "text/yaml; charset=utf-8";
  } else if (format === "singbox") {
    body = buildSingboxJson(u, info);
    ctype = "application/json; charset=utf-8";
  } else {
    body = b64encode(link + "\n");
    ctype = "text/plain; charset=utf-8";
  }
  return new Response(body, {
    headers: {
      "Content-Type": ctype,
      "Subscription-Userinfo": subUserinfo(u),
    },
  });
}

function qrSvg(text) {
  let qr;
  try {
    qr = qrcodegen.QrCode.encodeText(text, qrcodegen.QrCode.Ecc.MEDIUM);
  } catch {
    qr = qrcodegen.QrCode.encodeText(text, qrcodegen.QrCode.Ecc.LOW);
  }
  const size = qr.size;
  const border = 2;
  const scale = 8;
  const dim = (size + border * 2) * scale;
  let rects = "";
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (qr.getModule(x, y)) {
        rects += `<rect x="${(x + border) * scale}" y="${(y + border) * scale}" width="${scale}" height="${scale}"/>`;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${dim}" height="${dim}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#ffffff"/><g fill="#000000">${rects}</g></svg>`;
}

/* ---------------- router ---------------- */

export async function handleFetch(request, env) {
  const mdb = new MeteredDb(env.DB);
  const url = new URL(request.url);
  const path = url.pathname;
  const date = todayStr();
  let res;
  try {
    if (path === "/") {
      res = new Response(UI_HTML, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    } else if (path === "/api/config-public") {
      res = json({
        setupNeeded: !(await getSetting(mdb, "admin_hash")),
        version: VERSION,
      });
    } else if (path === "/api/me") {
      res = json({
        authed: await authOk(request, mdb),
        setupNeeded: !(await getSetting(mdb, "admin_hash")),
      });
    } else if (path === "/api/setup" && request.method === "POST") {
      res = await handleSetup(request, mdb, url);
    } else if (path === "/api/login" && request.method === "POST") {
      res = await handleLogin(request, mdb, url);
    } else if (path === "/api/logout" && request.method === "POST") {
      await setSetting(mdb, "session", "");
      res = json({ ok: true }, 200, {
        "Set-Cookie": "tp_token=; HttpOnly; Path=/; Max-Age=0",
      });
    } else if (path === "/api/qr") {
      if (!(await authOk(request, mdb))) {
        res = json({ error: "login required" }, 401);
      } else {
        const text = url.searchParams.get("text") || "";
        if (!text) res = json({ error: "text required" }, 400);
        else {
          res = new Response(qrSvg(text), {
            headers: { "Content-Type": "image/svg+xml" },
          });
        }
      }
    } else if (path === "/api/status") {
      if (!(await authOk(request, mdb))) {
        res = json({ error: "login required" }, 401);
      } else {
        res = await handleStatus(mdb, date);
      }
    } else if (path === "/api/settings") {
      if (!(await authOk(request, mdb))) {
        res = json({ error: "login required" }, 401);
      } else {
        res = await handleSettings(request, mdb);
      }
    } else if (path === "/api/change-password" && request.method === "POST") {
      if (!(await authOk(request, mdb))) {
        res = json({ error: "login required" }, 401);
      } else {
        res = await handleChangePassword(request, mdb);
      }
    } else if (path === "/api/users" && request.method === "GET") {
      if (!(await authOk(request, mdb))) {
        res = json({ error: "login required" }, 401);
      } else {
        res = await handleListUsers(request, mdb);
      }
    } else if (path === "/api/users" && request.method === "POST") {
      if (!(await authOk(request, mdb))) {
        res = json({ error: "login required" }, 401);
      } else {
        res = await handleCreateUser(request, mdb);
      }
    } else if (path.startsWith("/api/users/")) {
      if (!(await authOk(request, mdb))) {
        res = json({ error: "login required" }, 401);
      } else {
        const parts = path.split("/").filter(Boolean);
        const id = parts[2] || "";
        if (request.method === "DELETE" && parts.length === 3) {
          res = await handleUserAction(request, mdb, id, "delete");
        } else if (request.method === "POST" && parts.length === 4) {
          res = await handleUserAction(request, mdb, id, parts[3]);
        } else {
          res = json({ error: "not found" }, 404);
        }
      }
    } else if (path.startsWith("/sub/")) {
      res = await handleSub(request, mdb, decodeURIComponent(path.slice(5)));
    } else {
      res = json({ error: "not found" }, 404);
    }
  } catch (e) {
    res = json({ error: String((e && e.message) || e) }, 500);
  }
  /* Count API + subscription hits against the daily quota. The UI page
   * itself is not counted. */
  if (path.startsWith("/api/") || path.startsWith("/sub/")) {
    try {
      await recordUsage(mdb, date, mdb);
    } catch {
      /* Stats must never break the response. */
    }
  }
  return res;
}

/* ---------------- scheduled (daily cron) ---------------- */

export async function handleScheduled(env) {
  const mdb = new MeteredDb(env.DB);
  const now = Date.now();
  await mdb.prepare(
    "UPDATE users SET enabled = 0 WHERE expiry_ms < ? AND enabled = 1")
    .bind(now).run();
  const date = todayStr();
  const row = await mdb.prepare(
    "SELECT * FROM daily_stats WHERE date = ?").bind(date).first();
  if (!row) {
    await mdb.prepare(
      "INSERT INTO daily_stats (date, requests, d1_reads, d1_writes) VALUES (?, ?, ?, ?)")
      .bind(date, 0, 0, 0).run();
  }
  const raw = await getSetting(mdb, "session");
  if (raw) {
    try {
      const s = JSON.parse(raw);
      if (!s.expires_ms || s.expires_ms <= now) {
        await mdb.prepare("DELETE FROM settings WHERE key = ?")
          .bind("session").run();
      }
    } catch {
      await mdb.prepare("DELETE FROM settings WHERE key = ?")
        .bind("session").run();
    }
  }
}

export default {
  async fetch(request, env, ctx) {
    return handleFetch(request, env);
  },
  async scheduled(event, env, ctx) {
    await handleScheduled(env);
  },
};
