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
 *
 * Two ways a generated config can carry traffic (Feature B):
 *   - Direct mode (default, ZEUS-style): the Worker itself is the
 *     VLESS endpoint. No server of your own is needed: the client
 *     connects to this panel host and the Worker dials the requested
 *     address with Cloudflare's TCP sockets. TCP only — UDP/MUX are
 *     closed, and the internet sees a Cloudflare edge IP.
 *   - Tunnel mode: the Worker forwards the stream to your own
 *     VLESS+WebSocket origin (proxy_enabled + upstream_*). When the
 *     tunnel is configured it takes priority over direct mode.
 */

import { qrcodegen } from "./qrcodegen.js";
import { UI_HTML } from "./ui.js";

export const VERSION = "0.4.0";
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

/* ---------------- VLESS proxy (tunnel) helpers ---------------- */
/* Clean-room implementation from the public VLESS spec. The client
 * request header is:
 *   1 byte  version (0x00)
 *   16 bytes UUID
 *   1 byte  addon length M (0 for plain VLESS)
 *   M bytes addon
 *   1 byte  command (0x01 TCP, 0x02 UDP, 0x03 MUX)
 *   2 bytes port (big-endian)
 *   1 byte  address type (0x01 IPv4, 0x02 domain, 0x03 IPv6)
 *   address bytes (4 / 1+len / 16)
 *   then the raw stream.
 * The server replies with 2 bytes (version 0x00, addon length 0x00)
 * and then the raw stream. Only TCP (0x01) is proxied here; UDP/MUX
 * connections are closed. No code is copied from any proxy project. */

export function uuidBytesToString(b) {
  const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16)
    + "-" + h.slice(16, 20) + "-" + h.slice(20);
}

export function uuidStringToBytes(s) {
  const h = String(s || "").replace(/-/g, "");
  if (!/^[0-9a-fA-F]{32}$/.test(h)) return null;
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/* Parse a VLESS request header from the front of `buf` (Uint8Array).
 * Returns null when the buffer is too short to hold the full header
 * (the caller should wait for more bytes), { error } on a malformed
 * header, or the parsed header with headerLen + payload view. */
export function parseVlessHeader(buf) {
  if (buf.length < 22) return null; // 1 + 16 + 1 + 1 + 2 + 1 minimum
  let o = 0;
  const version = buf[o++];
  if (version !== 0) return { error: "unsupported vless version: " + version };
  const uuid = uuidBytesToString(buf.slice(o, o + 16));
  o += 16;
  const addonLen = buf[o++];
  if (buf.length < o + addonLen + 1 + 2 + 1) return null;
  o += addonLen;
  const command = buf[o++];
  const port = (buf[o] << 8) | buf[o + 1];
  o += 2;
  const atype = buf[o++];
  let address;
  if (atype === 1) {
    if (buf.length < o + 4) return null;
    address = [...buf.slice(o, o + 4)].join(".");
    o += 4;
  } else if (atype === 2) {
    if (buf.length < o + 1) return null;
    const len = buf[o++];
    if (buf.length < o + len) return null;
    address = new TextDecoder().decode(buf.slice(o, o + len));
    o += len;
  } else if (atype === 3) {
    if (buf.length < o + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) {
      parts.push(((buf[o + i] << 8) | buf[o + i + 1]).toString(16));
    }
    address = parts.join(":");
    o += 16;
  } else {
    return { error: "unknown address type: " + atype };
  }
  return { version, uuid, command, port, atype, address,
    headerLen: o, payload: buf.slice(o) };
}

/* Return a copy of a VLESS request buffer with the UUID (bytes 1..16)
 * replaced by `newUuid` (a UUID string). Returns null on a bad UUID. */
export function rewriteVlessUuid(buf, newUuid) {
  const bytes = uuidStringToBytes(newUuid);
  if (!bytes || buf.length < 17) return null;
  const out = new Uint8Array(buf);
  out.set(bytes, 1);
  return out;
}

/* Why a panel user may not use the proxy (null = allowed). */
export function proxyUserAllowed(user, now = Date.now()) {
  if (!user) return "unknown user";
  if (!user.enabled) return "user disabled";
  if (isExpired(user, now)) return "user expired";
  return null;
}

/* True when the session would reach the user's GB cap. limitBytes 0
 * means unlimited. */
export function proxyOverLimit(baseUsed, sessionBytes, limitBytes) {
  if (!limitBytes) return false;
  return baseUsed + sessionBytes >= limitBytes;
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

/* Settings keys and their defaults. auto_clean_ip / clean_ip_ms drive
 * Feature A (automatic clean IP); direct_enabled drives direct mode
 * (the Worker as its own VLESS endpoint, no server needed);
 * proxy_* drive the tunnel (the Worker forwards to your own
 * VLESS+WebSocket origin). All are plain key/value rows in the
 * settings table, edited through /api/settings. */
export const SETTING_KEYS = [
  "custom_domain", "ws_path", "clean_ip",
  "auto_clean_ip", "clean_ip_ms",
  "direct_enabled",
  "dial_url",
  "dial_token",
  "proxy_enabled", "upstream_host", "upstream_port",
  "upstream_path", "upstream_tls", "upstream_uuid",
];
export const SETTING_DEFAULTS = {
  custom_domain: "",
  ws_path: "/vless",
  clean_ip: "",
  auto_clean_ip: "0",
  clean_ip_ms: "",
  direct_enabled: "1",
  dial_url: "",
  dial_token: "",
  proxy_enabled: "0",
  upstream_host: "",
  upstream_port: "443",
  upstream_path: "/vless",
  upstream_tls: "1",
  upstream_uuid: "",
};

async function getSettings(mdb) {
  const out = {};
  for (const k of SETTING_KEYS) {
    const v = await getSetting(mdb, k);
    out[k] = v === null || v === undefined ? SETTING_DEFAULTS[k] : v;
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

async function getUserByUuid(mdb, uuid) {
  const row = await mdb.prepare(
    "SELECT * FROM users WHERE uuid = ?").bind(uuid).first();
  return normUser(row);
}

/* Add `delta` bytes to a user's counter (used by the proxy to account
 * proxied traffic; incremental so concurrent sessions do not clobber
 * each other). */
async function flushProxyUsage(mdb, userId, delta) {
  if (delta <= 0) return;
  await mdb.prepare(
    "UPDATE users SET used_bytes = used_bytes + ? WHERE id = ?")
    .bind(delta, userId).run();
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
    /* In proxy mode the panel itself is the tunnel endpoint: links
     * point at the panel host with the WS path and the panel user's
     * UUID, exactly like the non-proxy links already do. The clean IP
     * stays the dial address (it only changes how the edge is reached,
     * SNI is still the panel host). */
    proxy: s.proxy_enabled === "1",
  };
}

async function handleStatus(request, mdb, date) {
  const users = await listUsers(mdb);
  const stats = await getTodayStats(mdb, date);
  const s = await getSettings(mdb);
  const used = users.reduce((a, u) => a + (u.used_bytes || 0), 0);
  return json({
    demo: false,
    version: VERSION,
    users: { count: users.length, usedBytes: used },
    quota: quotaStatus(stats),
    cleanIp: {
      ip: s.clean_ip || "",
      ms: s.clean_ip_ms === "" ? null : Number(s.clean_ip_ms),
      auto: s.auto_clean_ip === "1",
    },
    direct: {
      enabled: s.direct_enabled === "1",
    },
    proxy: {
      enabled: s.proxy_enabled === "1",
      upstream: s.upstream_host
        ? s.upstream_host + ":" + (s.upstream_port || "443") : "",
    },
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

function toFlag(v) {
  return v === true || v === 1 || v === "1" || v === "true" ? "1" : "0";
}

async function handleSettings(request, mdb) {
  if (request.method === "GET") {
    return json(await getSettings(mdb));
  }
  const body = await readJson(request);
  if (!body) return json({ error: "bad json" }, 400);
  /* Merge with the stored settings: fields the client did not send
   * keep their old values (a partial save must not wipe the rest). */
  const next = await getSettings(mdb);
  if ("custom_domain" in body) {
    next.custom_domain = String(body.custom_domain || "").trim();
  }
  if ("ws_path" in body) {
    next.ws_path = String(body.ws_path || "/vless").trim() || "/vless";
    if (!next.ws_path.startsWith("/")) next.ws_path = "/" + next.ws_path;
  }
  if ("clean_ip" in body) {
    next.clean_ip = String(body.clean_ip || "").trim();
  }
  if ("auto_clean_ip" in body) {
    next.auto_clean_ip = toFlag(body.auto_clean_ip);
  }
  if ("clean_ip_ms" in body) {
    const ms = body.clean_ip_ms;
    if (ms === "" || ms === null || ms === undefined) {
      next.clean_ip_ms = "";
    } else {
      const n = Number(ms);
      if (!Number.isInteger(n) || n < 0) {
        return json({ error: "clean_ip_ms must be a non-negative integer" }, 400);
      }
      next.clean_ip_ms = String(n);
    }
  }
  if ("direct_enabled" in body) {
    next.direct_enabled = toFlag(body.direct_enabled);
  }
  if (typeof body.dial_url === "string") {
    next.dial_url = body.dial_url.trim();
  }
  if (typeof body.dial_token === "string") {
    next.dial_token = body.dial_token.trim();
  }
  if ("proxy_enabled" in body) {
    next.proxy_enabled = toFlag(body.proxy_enabled);
  }
  if ("upstream_host" in body) {
    next.upstream_host = String(body.upstream_host || "").trim();
    if (next.upstream_host.length > 253 || /\s/.test(next.upstream_host)) {
      return json({ error: "upstream_host is invalid" }, 400);
    }
  }
  if ("upstream_port" in body) {
    const p = Number(body.upstream_port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      return json({ error: "upstream_port must be 1-65535" }, 400);
    }
    next.upstream_port = String(p);
  }
  if ("upstream_path" in body) {
    next.upstream_path = String(body.upstream_path || "/vless").trim() || "/vless";
    if (!next.upstream_path.startsWith("/")) {
      next.upstream_path = "/" + next.upstream_path;
    }
  }
  if ("upstream_tls" in body) {
    next.upstream_tls = toFlag(body.upstream_tls);
  }
  if ("upstream_uuid" in body) {
    next.upstream_uuid = String(body.upstream_uuid || "").trim();
    if (next.upstream_uuid && !uuidStringToBytes(next.upstream_uuid)) {
      return json({ error: "upstream_uuid is not a valid UUID" }, 400);
    }
  }
  /* A live tunnel needs a destination: refuse to enable the proxy
   * without an upstream host and bridge UUID. */
  if (next.proxy_enabled === "1") {
    if (!next.upstream_host) {
      return json({ error: "proxy needs upstream_host" }, 400);
    }
    if (!next.upstream_uuid || !uuidStringToBytes(next.upstream_uuid)) {
      return json({ error: "proxy needs a valid upstream_uuid" }, 400);
    }
  }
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

/* ---------------- VLESS proxy (tunnel) ---------------- */

/* Build the 101 response carrying the client side of the WebSocket
 * pair. Cloudflare Workers accepts `new Response(null, { status: 101,
 * webSocket })`; Node's undici Response rejects status 101, so in a
 * test env fall back to a 200 Response carrying the socket (and the
 * intended status) as properties — production never hits this branch. */
function proxyResponse(clientSock) {
  try {
    return new Response(null, { status: 101, webSocket: clientSock });
  } catch {
    const res = new Response(null, { status: 200 });
    res.webSocket = clientSock;
    res.proxyStatus = 101;
    return res;
  }
}

/* Handle a WebSocket upgrade to the panel's WS path when the tunnel is
 * enabled. Returns null when this request is not a proxy upgrade (the
 * caller falls through to the normal router), otherwise a Response
 * (101 on success, 503 when the upstream is not configured).
 * `deps` lets tests inject stub sockets: { createPair, createUpstream }.
 * Flow: the client sends a VLESS header as its first message; the UUID
 * is validated against the D1 users table; the header's UUID is then
 * rewritten to the bridge UUID and the stream is piped to the upstream
 * VLESS-over-WebSocket origin, and back. Bytes in both directions are
 * counted toward the user's used_bytes (flushed to D1 on close and
 * every 1 MiB); the connection is cut when the GB cap is reached. */
export async function handleProxyUpgrade(request, mdb, ctx, deps = {}) {
  const enabled = await getSetting(mdb, "proxy_enabled");
  if (enabled !== "1") return null;
  const wsPath = (await getSetting(mdb, "ws_path")) || "/vless";
  const url = new URL(request.url);
  if (url.pathname !== wsPath) return null;
  const s = await getSettings(mdb);
  const upHost = (s.upstream_host || "").trim();
  const upUuid = (s.upstream_uuid || "").trim();
  if (!upHost || !uuidStringToBytes(upUuid)) {
    return new Response("proxy upstream not configured", { status: 503 });
  }
  const upPort = Number(s.upstream_port) || 443;
  const upPath = s.upstream_path || "/vless";
  const upUrl = (s.upstream_tls === "0" ? "ws" : "wss")
    + "://" + upHost + ":" + upPort + upPath;

  const createPair = deps.createPair
    || (() => Object.values(new WebSocketPair()));
  const createUpstream = deps.createUpstream
    || ((u) => new WebSocket(u));
  const pair = createPair();
  const clientSock = pair[0];
  const serverSock = pair[1];
  serverSock.accept();

  let buf = new Uint8Array(0);
  let authing = false;
  let authed = false;
  let user = null;
  let baseUsed = 0;
  let limitBytes = 0;
  let upstream = null;
  let upstreamOpen = false;
  let pending = [];
  let sessionBytes = 0;
  let flushedBytes = 0;
  let closed = false;

  const append = (a, b) => {
    const out = new Uint8Array(a.length + b.length);
    out.set(a);
    out.set(b, a.length);
    return out;
  };
  /* Binary WebSocket frames carry the VLESS stream; they must survive
   * byte-for-byte. `new Uint8Array(data)` is the catch-all for
   * ArrayBuffer-like payloads (it also copies a Uint8Array) — a plain
   * instanceof check misses frames whose buffer comes from another
   * realm, which silently drops the whole message. */
  const toBytes = (data) => {
    if (typeof data === "string") return new TextEncoder().encode(data);
    if (data instanceof Uint8Array) return data;
    try { return new Uint8Array(data); } catch { return new Uint8Array(0); }
  };
  const flush = async () => {
    const delta = sessionBytes - flushedBytes;
    if (!user || delta <= 0) return;
    flushedBytes = sessionBytes;
    try {
      await flushProxyUsage(mdb, user.id, delta);
    } catch { /* accounting must never break the stream */ }
  };
  const flushWait = () => {
    const p = flush();
    if (ctx && typeof ctx.waitUntil === "function") {
      try { ctx.waitUntil(p); } catch { /* ignore */ }
    }
  };
  const closeAll = () => {
    if (closed) return;
    closed = true;
    flushWait();
    try { serverSock.close(); } catch { /* ignore */ }
    try { if (upstream) upstream.close(); } catch { /* ignore */ }
  };
  const maybeFlush = () => {
    if (sessionBytes - flushedBytes >= 1048576) flush();
  };

    /* Binary frames can arrive as a Blob in this runtime (no
   * byteLength/length); those are read async, the rest goes
   * through toBytes. */
  const onChunk = (chunk) => {
    if (closed) return;
    if (authed) {
      sessionBytes += chunk.length;
      if (upstreamOpen && upstream) {
        try { upstream.send(chunk); } catch { /* ignore */ }
      } else {
        pending.push(chunk);
      }
      maybeFlush();
      if (proxyOverLimit(baseUsed, sessionBytes, limitBytes)) {
        flush();
        closeAll();
      }
      return;
    }
    buf = append(buf, chunk);
    if (authing) return;
    const parsed = parseVlessHeader(buf);
    if (parsed === null) return; // header not complete yet
    if (parsed.error || parsed.command !== 1) {
      closeAll(); // malformed header, or UDP/MUX (TCP only)
      return;
    }
    authing = true;
    getUserByUuid(mdb, parsed.uuid).then((u) => {
      if (closed) return;
      const why = proxyUserAllowed(u);
      if (why) { closeAll(); return; }
      if (u.gb_limit_bytes > 0 && u.used_bytes >= u.gb_limit_bytes) {
        closeAll();
        return;
      }
      user = u;
      baseUsed = u.used_bytes || 0;
      limitBytes = u.gb_limit_bytes || 0;
      authed = true;
      const first = rewriteVlessUuid(buf, upUuid);
      buf = new Uint8Array(0);
      if (!first) { closeAll(); return; }
      sessionBytes += first.length;
      pending.push(first);
      upstream = createUpstream(upUrl);
      upstream.addEventListener("open", () => {
        if (closed) {
          try { upstream.close(); } catch { /* ignore */ }
          return;
        }
        upstreamOpen = true;
        try { serverSock.send(new Uint8Array([0, 0])); } catch { /* ignore */ }
        for (const p of pending) {
          try { upstream.send(p); } catch { /* ignore */ }
        }
        pending = [];
        if (proxyOverLimit(baseUsed, sessionBytes, limitBytes)) {
          flush();
          closeAll();
        }
      });
      upstream.addEventListener("message", (ev2) => {
        if (closed) return;
        const data = ev2.data;
        const forward = (bytes) => {
          sessionBytes += bytes.length;
          try { serverSock.send(bytes); } catch { /* ignore */ }
          maybeFlush();
          if (proxyOverLimit(baseUsed, sessionBytes, limitBytes)) {
            flush();
            closeAll();
          }
        };
        if (typeof Blob !== "undefined" && data instanceof Blob) {
          data.arrayBuffer().then((ab) => forward(new Uint8Array(ab))).catch(() => closeAll());
          return;
        }
        forward(toBytes(data));
      });
      const upGone = () => closeAll();
      upstream.addEventListener("close", upGone);
      upstream.addEventListener("error", upGone);
    }).catch(() => closeAll());
  };
  serverSock.addEventListener("message", (ev) => {
    if (closed) return;
    const data = ev.data;
    if (typeof Blob !== "undefined" && data instanceof Blob) {
      data.arrayBuffer().then((ab) => onChunk(new Uint8Array(ab))).catch(() => closeAll());
      return;
    }
    onChunk(toBytes(data));
  });
  serverSock.addEventListener("close", () => closeAll());
  serverSock.addEventListener("error", () => closeAll());

  return proxyResponse(clientSock);
}

/* Direct mode (ZEUS-style): the Worker itself is the VLESS endpoint,
 * no server of your own is needed. The client connects VLESS-over-
 * WebSocket to this panel host; the Worker validates the UUID against
 * the D1 users table, strips the VLESS header, and relays the raw
 * stream to the tiny `tunnelify-dial` Worker, which dials the requested
 * address with Cloudflare's TCP sockets and pipes bytes back. Only TCP
 * is possible — UDP and MUX are closed, because a TCP socket cannot
 * carry them. Returns null when direct mode is off, the path does not
 * match, or this runtime cannot serve a WebSocket upgrade (the caller
 * falls through to the normal router). `deps` lets tests inject stubs:
 * { createPair, createDialWs }.
 *
 * Why a relay instead of dialling here: this panel's bundle must NOT
 * import cloudflare:sockets — any such import (dynamic literal, dynamic
 * computed, or static) makes production reject the whole Worker with
 * error 1101 a couple of minutes after deploy, even though the import
 * is never executed by plain requests. The dial Worker is tiny, and
 * the same import works fine there. The dial token lives in D1
 * settings (dial_url / dial_token) and never reaches the client. */
export async function handleDirectUpgrade(request, mdb, ctx, deps = {}) {
  const enabled = await getSetting(mdb, "direct_enabled");
  /* Absent means the default: direct mode is on unless explicitly "0". */
  if (enabled !== null && enabled !== undefined && enabled !== "1") return null;
  const wsPath = (await getSetting(mdb, "ws_path")) || "/vless";
  const url = new URL(request.url);
  if (url.pathname !== wsPath) return null;

  const createPair = deps.createPair
    || (() => Object.values(new WebSocketPair()));
  const createDialWs = deps.createDialWs || (async (host, port) => {
    const dialUrl = (await getSetting(mdb, "dial_url")) || "";
    const dialToken = (await getSetting(mdb, "dial_token")) || "";
    if (!dialUrl || !dialToken) throw new Error("dial not configured");
    const u = dialUrl.replace(/\/$/, "") + "/dial?host=" + encodeURIComponent(host)
      + "&port=" + port + "&token=" + encodeURIComponent(dialToken);
    const res = await fetch(u, { headers: { Upgrade: "websocket" } });
    const ws = res.webSocket;
    if (!ws) throw new Error("dial upgrade failed");
    ws.accept();
    return ws;
  });
  let pair;
  try {
    pair = createPair();
  } catch {
    return null; // no WebSocketPair in this runtime (e.g. Node tests)
  }
  const clientSock = pair[0];
  const serverSock = pair[1];
  serverSock.accept();

  let buf = new Uint8Array(0);
  let authing = false;
  let authed = false;
  let user = null;
  let baseUsed = 0;
  let limitBytes = 0;
  let dialWs = null;
  let dialOpen = false;
  let pending = [];
  let sessionBytes = 0;
  let flushedBytes = 0;
  let closed = false;

  const append = (a, b) => {
    const out = new Uint8Array(a.length + b.length);
    out.set(a);
    out.set(b, a.length);
    return out;
  };
  /* Binary WebSocket frames carry the VLESS stream; they must survive
   * byte-for-byte. `new Uint8Array(data)` is the catch-all for
   * ArrayBuffer-like payloads (it also copies a Uint8Array) — a plain
   * instanceof check misses frames whose buffer comes from another
   * realm, which silently drops the whole message. */
  const toBytes = (data) => {
    if (typeof data === "string") return new TextEncoder().encode(data);
    if (data instanceof Uint8Array) return data;
    try { return new Uint8Array(data); } catch { return new Uint8Array(0); }
  };
  const flush = async () => {
    const delta = sessionBytes - flushedBytes;
    if (!user || delta <= 0) return;
    flushedBytes = sessionBytes;
    try {
      await flushProxyUsage(mdb, user.id, delta);
    } catch { /* accounting must never break the stream */ }
  };
  const flushWait = () => {
    const p = flush();
    if (ctx && typeof ctx.waitUntil === "function") {
      try { ctx.waitUntil(p); } catch { /* ignore */ }
    }
  };
  const closeAll = () => {
    if (closed) return;
    closed = true;
    flushWait();
    try { serverSock.close(); } catch { /* ignore */ }
    try { if (dialWs) dialWs.close(); } catch { /* ignore */ }
  };
  const maybeFlush = () => {
    if (sessionBytes - flushedBytes >= 1048576) flush();
  };
  /* Target -> client: bytes arriving on the dial WebSocket go straight
   * to the client. Attached once the dial is up. */
  const attachDial = () => {
    dialWs.addEventListener("close", () => closeAll());
    dialWs.addEventListener("error", () => closeAll());
    dialWs.addEventListener("message", (ev) => {
      if (closed) return;
      const data = ev.data;
      const forward = (bytes) => {
        sessionBytes += bytes.length;
        try {
          serverSock.send(bytes);
        } catch {
          closeAll();
          return;
        }
        maybeFlush();
        if (proxyOverLimit(baseUsed, sessionBytes, limitBytes)) {
          flush();
          closeAll();
        }
      };
      if (typeof Blob !== "undefined" && data instanceof Blob) {
        data.arrayBuffer().then((ab) => forward(new Uint8Array(ab))).catch(() => closeAll());
        return;
      }
      forward(toBytes(data));
    });
  };

    /* Binary frames can arrive as a Blob in this runtime (no
   * byteLength/length); those are read async, the rest goes
   * through toBytes. */
  const onChunk = (chunk) => {
    if (closed) return;
    if (authed) {
      sessionBytes += chunk.length;
      if (dialOpen && dialWs) {
        try { dialWs.send(chunk); } catch { closeAll(); return; }
      } else {
        pending.push(chunk);
      }
      maybeFlush();
      if (proxyOverLimit(baseUsed, sessionBytes, limitBytes)) {
        flush();
        closeAll();
      }
      return;
    }
    buf = append(buf, chunk);
    if (authing) return;
    const parsed = parseVlessHeader(buf);
    if (parsed === null) return; // header not complete yet
    if (parsed.error || parsed.command !== 1) {
      closeAll(); // malformed header, or UDP/MUX (TCP only)
      return;
    }
    authing = true;
    const payload = parsed.payload; // bytes after the header
    getUserByUuid(mdb, parsed.uuid).then(async (u) => {
      if (closed) return;
      const why = proxyUserAllowed(u);
      if (why) { closeAll(); return; }
      if (u.gb_limit_bytes > 0 && u.used_bytes >= u.gb_limit_bytes) {
        closeAll();
        return;
      }
      let ws;
      try {
        ws = await createDialWs(parsed.address, parsed.port);
      } catch (e) {
        closeAll();
        return;
      }
      if (closed) {
        try { ws.close(); } catch { /* ignore */ }
        return;
      }
      dialWs = ws;
      user = u;
      baseUsed = u.used_bytes || 0;
      limitBytes = u.gb_limit_bytes || 0;
      authed = true;
      dialOpen = true;
      attachDial();
      /* The dial Worker only answers 101 after its TCP dial succeeds,
       * so the target is already connected: answer the client at once. */
      try {
        serverSock.send(new Uint8Array([0, 0]));
      } catch (e) {
        closeAll();
        return;
      }
      const first = [payload, ...pending];
      pending = [];
      for (const p of first) {
        if (!p || p.length === 0) continue;
        try { dialWs.send(p); } catch { closeAll(); return; }
      }
      /* The first payload was not counted on arrival (it came with
       * the header, before auth); pending chunks already were. */
      if (payload && payload.length) sessionBytes += payload.length;
      maybeFlush();
      if (proxyOverLimit(baseUsed, sessionBytes, limitBytes)) {
        flush();
        closeAll();
        return;
      }
    }).catch(() => closeAll());
  };
  serverSock.addEventListener("message", (ev) => {
    if (closed) return;
    const data = ev.data;
    if (typeof Blob !== "undefined" && data instanceof Blob) {
      data.arrayBuffer().then((ab) => onChunk(new Uint8Array(ab))).catch(() => closeAll());
      return;
    }
    onChunk(toBytes(data));
  });

    serverSock.addEventListener("close", () => closeAll());
  serverSock.addEventListener("error", () => closeAll());

return proxyResponse(clientSock);
}

/* ---------------- router ---------------- */

export async function handleFetch(request, env, ctx) {
  const mdb = new MeteredDb(env.DB);
  const url = new URL(request.url);
  const path = url.pathname;
  const date = todayStr();
  let res;
  try {
    /* WebSocket upgrades to the WS path are the VLESS endpoint
     * (Feature B): the configured tunnel first, direct mode second.
     * Anything else falls through to the normal HTTP routes below. */
    let proxied = null;
    const upgrade = (request.headers.get("Upgrade") || "").toLowerCase();
    if (upgrade === "websocket") {
      proxied = await handleProxyUpgrade(request, mdb, ctx);
      if (!proxied) proxied = await handleDirectUpgrade(request, mdb, ctx);
    }
    if (proxied) {
      res = proxied;
    } else if (path === "/") {
      res = new Response(UI_HTML, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          /* The page carries the app JS; never let a phone serve a stale
           * copy after a fix ships. */
          "Cache-Control": "no-store",
        },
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
        res = await handleStatus(request, mdb, date);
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
    return handleFetch(request, env, ctx);
  },
  async scheduled(event, env, ctx) {
    await handleScheduled(env);
  },
};
