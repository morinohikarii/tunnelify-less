#!/usr/bin/env node
/* Tests for the serverless Tunnelify Panel Worker.
 * Stdlib only — run:  node test_worker.mjs
 * The D1 binding is faked in-memory; no network, no wrangler needed.
 */

import test from "node:test";
import assert from "node:assert/strict";
import worker, {
  buildVlessLink,
  buildTrojanLink,
  buildSsLink,
  buildLink,
  buildClashYaml,
  buildSingboxJson,
  quotaStatus,
  validateUserInput,
  remainingBytes,
  isExpired,
  subUserinfo,
  b64urlEncode,
  FREE_LIMITS,
} from "./worker.js";

/* ---------------- fake D1 ---------------- */

const USER_COLS = ["id", "email", "uuid", "protocol", "gb_limit_bytes",
  "used_bytes", "expiry_ms", "enabled", "created_ms", "sub_token"];

class FakeStmt {
  constructor(fake, sql) {
    this.fake = fake;
    this.sql = sql.replace(/\s+/g, " ").trim();
    this.args = [];
  }
  bind(...args) {
    this.args = args;
    return this;
  }
  async first() {
    return this.fake.execFirst(this.sql, this.args);
  }
  async all() {
    return { results: this.fake.execAll(this.sql, this.args) };
  }
  async run() {
    return this.fake.execRun(this.sql, this.args);
  }
}

class FakeD1 {
  constructor() {
    this.users = new Map();
    this.settings = new Map();
    this.stats = new Map();
  }
  prepare(sql) {
    return new FakeStmt(this, sql);
  }
  _findUser(pred) {
    for (const u of this.users.values()) if (pred(u)) return { ...u };
    return null;
  }
  execFirst(sql, a) {
    if (sql === "SELECT value FROM settings WHERE key = ?") {
      return this.settings.has(a[0]) ? { value: this.settings.get(a[0]) } : null;
    }
    if (sql === "SELECT * FROM daily_stats WHERE date = ?") {
      return this.stats.get(a[0]) || null;
    }
    if (sql === "SELECT * FROM users WHERE id = ?") {
      return this.users.has(a[0]) ? { ...this.users.get(a[0]) } : null;
    }
    if (sql === "SELECT * FROM users WHERE email = ?") {
      return this._findUser((u) => u.email === a[0]);
    }
    if (sql === "SELECT * FROM users WHERE sub_token = ?") {
      return this._findUser((u) => u.sub_token === a[0]);
    }
    throw new Error("FakeD1: unsupported SELECT: " + sql);
  }
  execAll(sql) {
    if (sql === "SELECT * FROM users ORDER BY created_ms DESC") {
      return [...this.users.values()]
        .sort((x, y) => y.created_ms - x.created_ms)
        .map((u) => ({ ...u }));
    }
    throw new Error("FakeD1: unsupported SELECT ALL: " + sql);
  }
  execRun(sql, a) {
    if (sql === "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)") {
      this.settings.set(a[0], a[1]);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql === "DELETE FROM settings WHERE key = ?") {
      return { success: true, meta: { changes: this.settings.delete(a[0]) ? 1 : 0 } };
    }
    if (sql === "INSERT OR REPLACE INTO daily_stats (date, requests, d1_reads, d1_writes) VALUES (?, ?, ?, ?)") {
      this.stats.set(a[0], { date: a[0], requests: a[1], d1_reads: a[2], d1_writes: a[3] });
      return { success: true, meta: { changes: 1 } };
    }
    if (sql === "INSERT INTO daily_stats (date, requests, d1_reads, d1_writes) VALUES (?, ?, ?, ?)") {
      if (!this.stats.has(a[0])) {
        this.stats.set(a[0], { date: a[0], requests: a[1], d1_reads: a[2], d1_writes: a[3] });
      }
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO users (")) {
      const row = {};
      USER_COLS.forEach((c, i) => { row[c] = a[i]; });
      this.users.set(row.id, row);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql === "UPDATE users SET enabled = ? WHERE id = ?") {
      const u = this.users.get(a[1]);
      if (u) u.enabled = a[0];
      return { success: true, meta: { changes: u ? 1 : 0 } };
    }
    if (sql === "UPDATE users SET expiry_ms = ? WHERE id = ?") {
      const u = this.users.get(a[1]);
      if (u) u.expiry_ms = a[0];
      return { success: true, meta: { changes: u ? 1 : 0 } };
    }
    if (sql === "UPDATE users SET used_bytes = 0 WHERE id = ?") {
      const u = this.users.get(a[0]);
      if (u) u.used_bytes = 0;
      return { success: true, meta: { changes: u ? 1 : 0 } };
    }
    if (sql === "UPDATE users SET enabled = 0 WHERE expiry_ms < ? AND enabled = 1") {
      let n = 0;
      for (const u of this.users.values()) {
        if (u.expiry_ms < a[0] && u.enabled === 1) { u.enabled = 0; n++; }
      }
      return { success: true, meta: { changes: n } };
    }
    if (sql === "DELETE FROM users WHERE id = ?") {
      return { success: true, meta: { changes: this.users.delete(a[0]) ? 1 : 0 } };
    }
    throw new Error("FakeD1: unsupported statement: " + sql);
  }
}

/* ---------------- request helpers ---------------- */

function freshEnv() {
  return { DB: new FakeD1() };
}

function req(path, { method = "GET", body = undefined, cookie = "" } = {}) {
  const headers = new Headers();
  if (cookie) headers.set("Cookie", cookie);
  if (body !== undefined) headers.set("Content-Type", "application/json");
  return new Request("https://panel.test" + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

async function call(env, request) {
  const res = await worker.fetch(request, env, {});
  return res;
}

async function jsonBody(res) {
  return res.json();
}

function cookieFrom(res) {
  const sc = res.headers.get("Set-Cookie") || "";
  return sc.split(";")[0];
}

async function setupAuthed() {
  const env = freshEnv();
  const setup = await call(env, req("/api/setup", {
    method: "POST", body: { password: "adminpass123" },
  }));
  assert.equal(setup.status, 200, "setup should succeed");
  const cookie = cookieFrom(setup);
  assert.ok(cookie.startsWith("tp_token="), "setup returns a session cookie");
  return { env, cookie };
}

/* ---------------- pure functions ---------------- */

const UUID = "11111111-2222-3333-4444-555555555555";
const HOST = "panel.example.workers.dev";
const U = { email: "test@example", uuid: UUID, protocol: "vless" };

test("vless link is exact", () => {
  assert.equal(
    buildVlessLink(U, HOST, {}),
    "vless://11111111-2222-3333-4444-555555555555@panel.example.workers.dev:443"
    + "?encryption=none&security=tls&sni=panel.example.workers.dev"
    + "&type=ws&path=%2Fvless#test%40example");
});

test("trojan link is exact", () => {
  assert.equal(
    buildTrojanLink(U, HOST, {}),
    "trojan://11111111-2222-3333-4444-555555555555@panel.example.workers.dev:443"
    + "?security=tls&sni=panel.example.workers.dev"
    + "&type=ws&path=%2Fvless#test%40example");
});

test("shadowsocks link decodes to aes-256-gcm:uuid", () => {
  const link = buildSsLink(U, HOST, {});
  assert.match(link, /^ss:\/\/[A-Za-z0-9_-]+@panel\.example\.workers\.dev:443#test%40example$/);
  const creds = link.split("://")[1].split("@")[0]
    .replace(/-/g, "+").replace(/_/g, "/");
  assert.equal(Buffer.from(creds, "base64").toString(), "aes-256-gcm:" + UUID);
});

test("clean IP replaces address but SNI stays the domain", () => {
  const link = buildVlessLink(U, HOST, { cleanIp: "104.16.0.1" });
  assert.ok(link.includes("@104.16.0.1:443"), "address is the clean IP");
  assert.ok(link.includes("sni=panel.example.workers.dev"), "SNI stays the domain");
  assert.equal(buildLink({ ...U, protocol: "trojan" }, HOST, {}).split("://")[0], "trojan");
  assert.equal(buildLink({ ...U, protocol: "ss" }, HOST, {}).split("://")[0], "ss");
  assert.equal(buildLink(U, HOST, {}).split("://")[0], "vless");
});

test("b64url has no + / or padding", () => {
  const out = b64urlEncode("aes-256-gcm:" + UUID);
  assert.ok(!/[+/=]/.test(out));
  assert.equal(Buffer.from(out.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString(), "aes-256-gcm:" + UUID);
});

test("clash yaml + sing-box json contents", () => {
  const info = { host: HOST, addr: HOST, path: "/vless" };
  const yaml = buildClashYaml(U, info);
  assert.match(yaml, /type: vless/);
  assert.match(yaml, new RegExp(UUID));
  assert.match(yaml, /server: panel\.example\.workers\.dev/);
  assert.match(yaml, /path: \/vless/);
  assert.match(yaml, /MATCH,PROXY/);
  const sb = JSON.parse(buildSingboxJson(U, info));
  assert.equal(sb.outbounds[0].type, "vless");
  assert.equal(sb.outbounds[0].server_port, 443);
  assert.equal(sb.outbounds[0].uuid, UUID);
  assert.equal(sb.outbounds[0].transport.path, "/vless");
  assert.equal(sb.outbounds[0].tls.server_name, HOST);
  const trojanSb = JSON.parse(buildSingboxJson({ ...U, protocol: "trojan" }, info));
  assert.equal(trojanSb.outbounds[0].type, "trojan");
  const ssYaml = buildClashYaml({ ...U, protocol: "ss" }, info);
  assert.match(ssYaml, /cipher: aes-256-gcm/);
  assert.match(ssYaml, /plugin: v2ray-plugin/);
});

test("quota math and warnings", () => {
  const q = quotaStatus({ date: "2026-12-09", requests: 80000, d1_reads: 100000, d1_writes: 90000 });
  assert.equal(q.requestsPct, 80);
  assert.equal(q.d1ReadsPct, 2);
  assert.equal(q.d1WritesPct, 90);
  assert.equal(q.requestsLimit, FREE_LIMITS.requestsPerDay);
  assert.ok(q.warnings.some((w) => w.includes("requests")));
  assert.ok(q.warnings.some((w) => w.includes("writes")));
  assert.ok(!q.warnings.some((w) => w.includes("reads")));
  const ok = quotaStatus({ date: "2026-12-09", requests: 10, d1_reads: 10, d1_writes: 10 });
  assert.deepEqual(ok.warnings, []);
});

test("user validation rejects bad input", () => {
  assert.equal(validateUserInput("a@b", 10, 30), null);
  assert.equal(validateUserInput("x", 10, 30) !== null, true);
  assert.ok(validateUserInput("bad email!", 10, 30));
  assert.ok(validateUserInput("a@b", -1, 30));
  assert.ok(validateUserInput("a@b", 10001, 30));
  assert.ok(validateUserInput("a@b", 10, 0));
  assert.ok(validateUserInput("a@b", 10, 3651));
  assert.equal(validateUserInput("a@b", 0, 1), null, "0 GB = unlimited is allowed");
});

test("remaining bytes / expiry / sub userinfo", () => {
  assert.equal(remainingBytes({ gb_limit_bytes: 10737418240, used_bytes: 1073741824 }), 9663676416);
  assert.equal(remainingBytes({ gb_limit_bytes: 100, used_bytes: 500 }), 0, "over-use clamps to 0");
  assert.equal(remainingBytes({ gb_limit_bytes: 0, used_bytes: 5 }), null, "unlimited");
  assert.equal(isExpired({ expiry_ms: Date.now() - 1000 }), true);
  assert.equal(isExpired({ expiry_ms: Date.now() + 1000 }), false);
  assert.equal(
    subUserinfo({ used_bytes: 123, gb_limit_bytes: 456, expiry_ms: 1790000000000 }),
    "upload=0; download=123; total=456; expire=1790000000");
});

/* ---------------- HTTP behaviour ---------------- */

test("UI loads and setup is required on first run", async () => {
  const env = freshEnv();
  const home = await call(env, req("/"));
  assert.equal(home.status, 200);
  const html = await home.text();
  assert.match(html, /Tunnelify Panel/);
  // boot-failure UI: if the first API call fails the page must show an
  // error card with a retry button instead of staying blank forever.
  assert.match(html, /id="bootErr"/);
  assert.match(html, /id="bootRetry"/);
  assert.match(html, /error:"network"/);
  // ZEUS-style dashboard: header icon nav, big-number stat cards,
  // usage-bar CSS for the users table.
  assert.match(html, /id="topNav"/);
  assert.match(html, /id="statCards"/);
  assert.match(html, /id="dashUsers"/);
  assert.match(html, /id="dashTraffic"/);
  assert.match(html, /id="quotaCards"/);
  assert.match(html, /bar slim/);
  assert.match(html, /button\.mini/);
  // the inline <script> must be valid JS: a syntax error would silently
  // blank the whole panel (no boot, no screens ever render).
  const script = html.match(/<script>\n([\s\S]*?)<\/script>/);
  assert.ok(script, "inline script present");
  assert.doesNotThrow(() => new Function(script[1]));
  const pub = await call(env, req("/api/config-public"));
  assert.equal((await jsonBody(pub)).setupNeeded, true);
  const me = await call(env, req("/api/me"));
  assert.equal((await jsonBody(me)).authed, false);
});

test("setup twice fails; short password fails", async () => {
  const env = freshEnv();
  const short = await call(env, req("/api/setup", { method: "POST", body: { password: "short" } }));
  assert.equal(short.status, 400);
  const ok = await call(env, req("/api/setup", { method: "POST", body: { password: "adminpass123" } }));
  assert.equal(ok.status, 200);
  const again = await call(env, req("/api/setup", { method: "POST", body: { password: "otherpass123" } }));
  assert.equal(again.status, 400);
});

test("login: wrong password 401, right password works, unauthed API 401", async () => {
  const { env, cookie } = await setupAuthed();
  const bad = await call(env, req("/api/login", { method: "POST", body: { password: "nope-nope-nope" } }));
  assert.equal(bad.status, 401);
  const good = await call(env, req("/api/login", { method: "POST", body: { password: "adminpass123" } }));
  assert.equal(good.status, 200);
  // Login rotates the single session: the setup cookie is now stale,
  // so the authed call must use the fresh login cookie.
  const freshCookie = cookieFrom(good);
  const unauth = await call(env, req("/api/users"));
  assert.equal(unauth.status, 401);
  const authed = await call(env, req("/api/users", { cookie: freshCookie }));
  assert.equal(authed.status, 200);
});

test("change password invalidates the old one", async () => {
  const { env, cookie } = await setupAuthed();
  const bad = await call(env, req("/api/change-password", { method: "POST", body: { current: "wrongpass1", next: "newpass123" }, cookie }));
  assert.equal(bad.status, 401);
  const ok = await call(env, req("/api/change-password", { method: "POST", body: { current: "adminpass123", next: "newpass123" }, cookie }));
  assert.equal(ok.status, 200);
  const oldLogin = await call(env, req("/api/login", { method: "POST", body: { password: "adminpass123" } }));
  assert.equal(oldLogin.status, 401);
  const newLogin = await call(env, req("/api/login", { method: "POST", body: { password: "newpass123" } }));
  assert.equal(newLogin.status, 200);
});

test("e2e: create -> sub (base64/clash/singbox) -> toggle -> extend -> reset -> delete", async () => {
  const { env, cookie } = await setupAuthed();

  const created = await call(env, req("/api/users", {
    method: "POST",
    body: { email: "alice@example", protocol: "vless", gb: 10, days: 30 },
    cookie,
  }));
  assert.equal(created.status, 201);
  const createdJson = await jsonBody(created);
  const user = createdJson.user;
  assert.ok(user.uuid);
  assert.equal(user.gb_limit_bytes, 10 * 1073741824);
  assert.ok(user.link.startsWith("vless://"));
  assert.match(user.link, /sni=panel\.test/);
  assert.ok(user.sub_token && user.sub_token.length === 16);

  // duplicate email rejected
  const dup = await call(env, req("/api/users", {
    method: "POST",
    body: { email: "alice@example", protocol: "vless", gb: 1, days: 1 },
    cookie,
  }));
  assert.equal(dup.status, 400);

  // subscription: base64
  const sub = await call(env, req("/sub/" + user.sub_token));
  assert.equal(sub.status, 200);
  assert.match(sub.headers.get("Subscription-Userinfo"), /upload=0; download=0; total=10737418240; expire=/);
  const decoded = Buffer.from(await sub.text(), "base64").toString();
  assert.equal(decoded, user.link + "\n");

  // subscription: clash + singbox
  const clash = await call(env, req("/sub/" + user.sub_token + "?format=clash"));
  assert.equal(clash.status, 200);
  assert.match(await clash.text(), /type: vless/);
  const singbox = await call(env, req("/sub/" + user.sub_token + "?format=singbox"));
  assert.equal(JSON.parse(await singbox.text()).outbounds[0].type, "vless");

  // unknown token 404
  const missing = await call(env, req("/sub/0000000000000000"));
  assert.equal(missing.status, 404);

  // toggle off -> sub 403
  const tog = await call(env, req("/api/users/" + user.id + "/toggle", { method: "POST", body: {}, cookie }));
  assert.equal(tog.status, 200);
  const subOff = await call(env, req("/sub/" + user.sub_token));
  assert.equal(subOff.status, 403);
  await call(env, req("/api/users/" + user.id + "/toggle", { method: "POST", body: {}, cookie }));

  // extend
  const before = (await jsonBody(await call(env, req("/api/users", { cookie })))).users[0].expiry_ms;
  const ext = await call(env, req("/api/users/" + user.id + "/extend", { method: "POST", body: { days: 5 }, cookie }));
  assert.equal(ext.status, 200);
  const after = (await jsonBody(await call(env, req("/api/users", { cookie })))).users[0].expiry_ms;
  assert.equal(after - before, 5 * 86400000);

  // reset (set usage first, directly in the fake)
  env.DB.users.get(user.id).used_bytes = 5000000000;
  const reset = await call(env, req("/api/users/" + user.id + "/reset", { method: "POST", body: {}, cookie }));
  assert.equal(reset.status, 200);
  assert.equal(env.DB.users.get(user.id).used_bytes, 0);

  // delete
  const del = await call(env, req("/api/users/" + user.id, { method: "DELETE", cookie }));
  assert.equal(del.status, 200);
  const list = await jsonBody(await call(env, req("/api/users", { cookie })));
  assert.equal(list.users.length, 0);
  const subGone = await call(env, req("/sub/" + user.sub_token));
  assert.equal(subGone.status, 404);
});

test("settings change the generated links", async () => {
  const { env, cookie } = await setupAuthed();
  const saved = await call(env, req("/api/settings", {
    method: "POST",
    body: { custom_domain: "panel.example.com", ws_path: "/go", clean_ip: "104.16.0.1" },
    cookie,
  }));
  assert.equal(saved.status, 200);
  const created = await call(env, req("/api/users", {
    method: "POST",
    body: { email: "bob@example", protocol: "trojan", gb: 0, days: 7 },
    cookie,
  }));
  const link = (await jsonBody(created)).user.link;
  assert.ok(link.startsWith("trojan://"));
  assert.ok(link.includes("@104.16.0.1:443"), "clean IP is the address");
  assert.ok(link.includes("sni=panel.example.com"), "SNI is the custom domain");
  assert.ok(link.includes("path=%2Fgo"), "custom WS path");
});

test("status shows quota counters growing", async () => {
  const { env, cookie } = await setupAuthed();
  const st = await call(env, req("/api/status", { cookie }));
  assert.equal(st.status, 200);
  const j = await jsonBody(st);
  assert.equal(j.demo, false);
  assert.equal(j.version, "0.2.0");
  assert.ok(j.quota.requests > 0, "requests were counted");
  assert.equal(j.quota.requestsPct, Math.round((100 * j.quota.requests) / 100000));
  assert.ok(j.quota.d1Reads > 0);
  assert.ok(j.quota.d1Writes > 0);
  assert.deepEqual(j.quota.warnings, []);
});

test("QR endpoint returns an SVG with a finder pattern", async () => {
  const { env, cookie } = await setupAuthed();
  const unauth = await call(env, req("/api/qr?text=hello"));
  assert.equal(unauth.status, 401);
  const res = await call(env, req("/api/qr?text=hello", { cookie }));
  assert.equal(res.status, 200);
  assert.match(res.headers.get("Content-Type"), /image\/svg\+xml/);
  const svg = await res.text();
  assert.match(svg, /<svg/);
  assert.match(svg, /<rect/);
  // A v1 QR is 21 modules + 2*2 border = 25 * 8px = 200 wide.
  assert.match(svg, /width="200"/);
});

test("scheduled() disables expired users and rolls the day", async () => {
  const { env, cookie } = await setupAuthed();
  const created = await call(env, req("/api/users", {
    method: "POST",
    body: { email: "old@example", protocol: "vless", gb: 1, days: 1 },
    cookie,
  }));
  const user = (await jsonBody(created)).user;
  env.DB.users.get(user.id).expiry_ms = Date.now() - 1000;
  await worker.scheduled({}, env, {});
  const list = await jsonBody(await call(env, req("/api/users", { cookie })));
  assert.equal(list.users[0].enabled, false);
  assert.equal(list.users[0].expired, true);
});
