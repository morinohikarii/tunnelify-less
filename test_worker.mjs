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
  parseVlessHeader,
  rewriteVlessUuid,
  uuidBytesToString,
  uuidStringToBytes,
  proxyUserAllowed,
  proxyOverLimit,
  handleProxyUpgrade,
  handleDirectUpgrade,
  MeteredDb,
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
    if (sql === "SELECT * FROM users WHERE uuid = ?") {
      return this._findUser((u) => u.uuid === a[0]);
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
    if (sql === "UPDATE users SET used_bytes = used_bytes + ? WHERE id = ?") {
      const u = this.users.get(a[1]);
      if (u) u.used_bytes += a[0];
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
  assert.equal(j.version, "0.4.0");
  assert.ok(j.quota.requests > 0, "requests were counted");
  assert.equal(j.quota.requestsPct, Math.round((100 * j.quota.requests) / 100000));
  assert.ok(j.quota.d1Reads > 0);
  assert.ok(j.quota.d1Writes > 0);
  assert.deepEqual(j.quota.warnings, []);
  // Feature A/B status: clean IP + tunnel info ride along.
  assert.deepEqual(j.cleanIp, { ip: "", ms: null, auto: false });
  assert.deepEqual(j.proxy, { enabled: false, upstream: "" });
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

/* ---------------- Feature A: automatic clean IP ---------------- */

test("settings: auto clean ip + proxy settings round-trip and validation", async () => {
  const { env, cookie } = await setupAuthed();
  // auto clean IP fields round-trip
  const saved = await call(env, req("/api/settings", {
    method: "POST",
    body: { auto_clean_ip: "1", clean_ip: "104.16.0.1", clean_ip_ms: 123 },
    cookie,
  }));
  assert.equal(saved.status, 200);
  const got = await jsonBody(await call(env, req("/api/settings", { cookie })));
  assert.equal(got.auto_clean_ip, "1");
  assert.equal(got.clean_ip, "104.16.0.1");
  assert.equal(got.clean_ip_ms, "123");
  assert.equal(got.proxy_enabled, "0", "defaults are present");
  assert.equal(got.upstream_tls, "1", "upstream TLS defaults on");
  // a partial save keeps the fields it did not send
  const partial = await call(env, req("/api/settings", {
    method: "POST", body: { custom_domain: "panel.example.com" }, cookie,
  }));
  assert.equal(partial.status, 200);
  const got2 = await jsonBody(await call(env, req("/api/settings", { cookie })));
  assert.equal(got2.auto_clean_ip, "1");
  assert.equal(got2.clean_ip, "104.16.0.1");
  assert.equal(got2.custom_domain, "panel.example.com");
  // bad clean_ip_ms rejected
  const badMs = await call(env, req("/api/settings", {
    method: "POST", body: { clean_ip_ms: -5 }, cookie,
  }));
  assert.equal(badMs.status, 400);
  // proxy: enabling without an upstream is refused
  const bad1 = await call(env, req("/api/settings", {
    method: "POST", body: { proxy_enabled: "1" }, cookie,
  }));
  assert.equal(bad1.status, 400);
  // a bad bridge UUID is refused
  const bad2 = await call(env, req("/api/settings", {
    method: "POST",
    body: { proxy_enabled: "1", upstream_host: "up.example.com", upstream_uuid: "not-a-uuid" },
    cookie,
  }));
  assert.equal(bad2.status, 400);
  // a bad port is refused
  const bad3 = await call(env, req("/api/settings", {
    method: "POST", body: { upstream_port: 70000 }, cookie,
  }));
  assert.equal(bad3.status, 400);
  // a valid proxy config saves
  const ok = await call(env, req("/api/settings", {
    method: "POST",
    body: {
      proxy_enabled: "1", upstream_host: "up.example.com",
      upstream_port: 8443, upstream_path: "/go", upstream_tls: "0",
      upstream_uuid: "33333333-4444-5555-6666-777777777777",
    },
    cookie,
  }));
  assert.equal(ok.status, 200);
  const got3 = await jsonBody(await call(env, req("/api/settings", { cookie })));
  assert.equal(got3.proxy_enabled, "1");
  assert.equal(got3.upstream_host, "up.example.com");
  assert.equal(got3.upstream_port, "8443");
  assert.equal(got3.upstream_path, "/go");
  assert.equal(got3.upstream_tls, "0");
  assert.equal(got3.upstream_uuid, "33333333-4444-5555-6666-777777777777");
  // status reports the clean-IP + tunnel state
  const st = await jsonBody(await call(env, req("/api/status", { cookie })));
  assert.deepEqual(st.cleanIp, { ip: "104.16.0.1", ms: 123, auto: true });
  assert.deepEqual(st.proxy, { enabled: true, upstream: "up.example.com:8443" });
});

/* ---------------- Feature B: VLESS proxy (tunnel) ---------------- */

const PROXY_USER_UUID = "22222222-3333-4444-5555-666666666666";
const BRIDGE_UUID = "33333333-4444-5555-6666-777777777777";

function vlessHeader(uuidStr, { command = 1, address = "example.com", port = 443, payload = "" } = {}) {
  const uuidBytes = Buffer.from(uuidStr.replace(/-/g, ""), "hex");
  const addr = Buffer.from(address, "utf8");
  const head = Buffer.alloc(1 + 16 + 1 + 1 + 2 + 1 + 1 + addr.length);
  let o = 0;
  head[o++] = 0; // version
  uuidBytes.copy(head, o); o += 16;
  head[o++] = 0; // addon length
  head[o++] = command;
  head.writeUInt16BE(port, o); o += 2;
  head[o++] = 2; // domain
  head[o++] = addr.length;
  addr.copy(head, o); o += addr.length;
  return Buffer.concat([head, Buffer.from(payload, "utf8")]);
}

test("vless header parse: domain/ipv4/ipv6, incomplete, bad version", () => {
  const buf = vlessHeader(PROXY_USER_UUID, { payload: "hello" });
  const p = parseVlessHeader(new Uint8Array(buf));
  assert.equal(p.error, undefined);
  assert.equal(p.version, 0);
  assert.equal(p.uuid, PROXY_USER_UUID);
  assert.equal(p.command, 1);
  assert.equal(p.port, 443);
  assert.equal(p.atype, 2);
  assert.equal(p.address, "example.com");
  assert.equal(p.headerLen, buf.length - 5);
  assert.equal(Buffer.from(p.payload).toString(), "hello");

  // IPv4 address type, built manually (the helper above uses domain)
  const head4 = Buffer.alloc(1 + 16 + 1 + 1 + 2 + 1 + 4);
  let o = 0;
  head4[o++] = 0;
  Buffer.from(PROXY_USER_UUID.replace(/-/g, ""), "hex").copy(head4, o); o += 16;
  head4[o++] = 0;
  head4[o++] = 1;
  head4.writeUInt16BE(8443, o); o += 2;
  head4[o++] = 1;
  Buffer.from([1, 2, 3, 4]).copy(head4, o); o += 4;
  const p4 = parseVlessHeader(new Uint8Array(Buffer.concat([head4, Buffer.from("data")])));
  assert.equal(p4.atype, 1);
  assert.equal(p4.address, "1.2.3.4");
  assert.equal(p4.port, 8443);
  assert.equal(Buffer.from(p4.payload).toString(), "data");

  // incomplete header -> null (caller waits for more bytes)
  assert.equal(parseVlessHeader(new Uint8Array(buf.subarray(0, 10))), null);
  assert.equal(parseVlessHeader(new Uint8Array(0)), null);
  // bad version -> error
  const bad = Buffer.from(buf);
  bad[0] = 1;
  assert.ok(parseVlessHeader(new Uint8Array(bad)).error);
  // UDP command parses (the proxy itself rejects it)
  assert.equal(parseVlessHeader(new Uint8Array(vlessHeader(PROXY_USER_UUID, { command: 2 }))).command, 2);
});

test("uuid conversions round-trip; rewrite replaces only the UUID", () => {
  const bytes = uuidStringToBytes(PROXY_USER_UUID);
  assert.equal(bytes.length, 16);
  assert.equal(uuidBytesToString(bytes), PROXY_USER_UUID);
  assert.equal(uuidStringToBytes("not-a-uuid"), null);
  assert.equal(uuidStringToBytes(""), null);
  const buf = vlessHeader(PROXY_USER_UUID, { payload: "hello" });
  const out = rewriteVlessUuid(new Uint8Array(buf), BRIDGE_UUID);
  assert.ok(out);
  assert.equal(uuidBytesToString(out.slice(1, 17)), BRIDGE_UUID);
  // everything after the UUID is untouched
  assert.deepEqual(Buffer.from(out.slice(17)), Buffer.from(buf.slice(17)));
  assert.equal(rewriteVlessUuid(new Uint8Array(buf), "bad"), null);
});

test("proxyUserAllowed + proxyOverLimit", () => {
  const now = Date.now();
  assert.equal(proxyUserAllowed(null), "unknown user");
  assert.equal(proxyUserAllowed({ enabled: 0, expiry_ms: now + 1000 }), "user disabled");
  assert.equal(proxyUserAllowed({ enabled: 1, expiry_ms: now - 1000 }), "user expired");
  assert.equal(proxyUserAllowed({ enabled: 1, expiry_ms: now + 1000 }), null);
  assert.equal(proxyOverLimit(0, 100, 0), false, "0 limit = unlimited");
  assert.equal(proxyOverLimit(90, 9, 100), false);
  assert.equal(proxyOverLimit(90, 10, 100), true);
  assert.equal(proxyOverLimit(100, 0, 100), true, "already at the cap");
});

test("vless links in proxy mode point at the panel host with the user UUID", async () => {
  const { env, cookie } = await setupAuthed();
  await call(env, req("/api/settings", {
    method: "POST",
    body: {
      proxy_enabled: "1", upstream_host: "up.example.com",
      upstream_uuid: BRIDGE_UUID, custom_domain: "panel.example.com",
      clean_ip: "104.16.0.1",
    },
    cookie,
  }));
  const created = await call(env, req("/api/users", {
    method: "POST",
    body: { email: "px@example", protocol: "vless", gb: 5, days: 30 },
    cookie,
  }));
  const user = (await jsonBody(created)).user;
  assert.ok(user.link.startsWith("vless://" + user.uuid + "@104.16.0.1:443"));
  assert.ok(user.link.includes("sni=panel.example.com"), "SNI is the panel host");
  assert.ok(user.link.includes("type=ws&path=%2Fvless"), "WS path is the panel path");
  // the subscription carries the same panel link
  const sub = await call(env, req("/sub/" + user.sub_token));
  assert.equal(sub.status, 200);
  assert.equal(Buffer.from(await sub.text(), "base64").toString(), user.link + "\n");
});

/* --- proxy routing through the normal fetch handler --- */

function wsReq(path) {
  return new Request("https://panel.test" + path, {
    headers: { Upgrade: "websocket" },
  });
}

test("proxy routing: disabled -> 404, enabled without upstream -> 503, wrong path -> 404", async () => {
  const { env } = await setupAuthed();
  // tunnel off: a WS upgrade to /vless is just a 404
  assert.equal((await call(env, wsReq("/vless"))).status, 404);
  // tunnel on but no upstream configured
  env.DB.settings.set("proxy_enabled", "1");
  assert.equal((await call(env, wsReq("/vless"))).status, 503);
  // tunnel on, wrong path
  env.DB.settings.set("upstream_host", "up.example.com");
  env.DB.settings.set("upstream_uuid", BRIDGE_UUID);
  assert.equal((await call(env, wsReq("/other"))).status, 404);
  // plain HTTP (no Upgrade) to /vless is still a 404
  assert.equal((await call(env, req("/vless"))).status, 404);
});

/* --- full proxy flow with stub sockets --- */

class StubSocket {
  constructor() {
    this.listeners = {};
    this.sent = [];
    this.closed = false;
    this.accepted = false;
    this.peer = null;
    this.url = "";
  }
  addEventListener(type, fn) {
    (this.listeners[type] ||= []).push(fn);
  }
  _emit(type, data) {
    for (const fn of this.listeners[type] || []) {
      fn(data === undefined ? {} : { data });
    }
  }
  send(data) {
    this.sent.push(data);
    if (this.peer) this.peer._emit("message", data);
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    this._emit("close");
    if (this.peer) this.peer._emit("close");
  }
  accept() { this.accepted = true; }
  open() { this._emit("open"); }
}

function stubPair() {
  const client = new StubSocket();
  const server = new StubSocket();
  client.peer = server;
  return [client, server];
}

const tick = (ms = 15) => new Promise((r) => setTimeout(r, ms));

function proxyEnv(overUser = {}) {
  const env = freshEnv();
  const user = {
    id: "u-proxy", email: "proxy@example", uuid: PROXY_USER_UUID,
    protocol: "vless", gb_limit_bytes: 10 * 1073741824, used_bytes: 0,
    expiry_ms: Date.now() + 86400000, enabled: 1,
    created_ms: Date.now(), sub_token: "aabbccddeeff0011",
    ...overUser,
  };
  env.DB.users.set(user.id, user);
  env.DB.settings.set("proxy_enabled", "1");
  env.DB.settings.set("upstream_host", "up.example.com");
  env.DB.settings.set("upstream_port", "443");
  env.DB.settings.set("upstream_path", "/vless");
  env.DB.settings.set("upstream_tls", "1");
  env.DB.settings.set("upstream_uuid", BRIDGE_UUID);
  return { env, user };
}

function proxyDeps() {
  let upstreamSock = null;
  let upstreamUrl = "";
  return {
    get upstreamSock() { return upstreamSock; },
    get upstreamUrl() { return upstreamUrl; },
    createPair: stubPair,
    createUpstream: (u) => {
      upstreamUrl = u;
      upstreamSock = new StubSocket();
      upstreamSock.url = u;
      return upstreamSock;
    },
  };
}

test("proxy e2e with stubs (real): auth, UUID rewrite, echo, byte counting", async () => {
  const { env, user } = proxyEnv();
  const deps = proxyDeps();
  // handleProxyUpgrade expects the MeteredDb the router builds.
  const mdb = new MeteredDb(env.DB);
  const res = await handleProxyUpgrade(wsReq("/vless"), mdb, {}, deps);
  assert.equal(res.proxyStatus, 101, "Node cannot build a real 101 Response; the socket rides along");
  assert.ok(res.webSocket, "client socket is attached");
  const client = res.webSocket;
  const server = client.peer;
  assert.ok(server.accepted, "server side accepted");

  const first = vlessHeader(PROXY_USER_UUID, { payload: "hello" });
  client.send(first);
  await tick();
  assert.ok(deps.upstreamSock, "upstream socket created after auth");
  assert.equal(deps.upstreamUrl, "wss://up.example.com:443/vless");
  assert.equal(deps.upstreamSock.sent.length, 0, "nothing forwarded before upstream opens");

  deps.upstreamSock.open();
  await tick();
  // the 2-byte VLESS response header reaches the client
  assert.ok(server.sent.some((b) => Buffer.from(b).equals(Buffer.from([0, 0]))),
    "client got the 2-byte VLESS response");
  // the first message reached the upstream with the BRIDGE uuid
  assert.equal(deps.upstreamSock.sent.length, 1);
  const forwarded = Buffer.from(deps.upstreamSock.sent[0]);
  assert.equal(uuidBytesToString(forwarded.subarray(1, 17)), BRIDGE_UUID);
  assert.deepEqual(forwarded.subarray(17), Buffer.from(first.subarray(17)));

  // upstream -> client
  deps.upstreamSock._emit("message", Buffer.from("world"));
  await tick();
  assert.ok(server.sent.some((b) => Buffer.from(b).toString() === "world"),
    "upstream data reached the client");

  // client -> upstream after open
  client.send(Buffer.from("more data"));
  await tick();
  assert.ok(deps.upstreamSock.sent.some((b) => Buffer.from(b).toString() === "more data"));

  // close flushes the byte count: 39 (header+hello) + 9 (more data) + 5 (world)
  client.close();
  await tick(30);
  assert.equal(env.DB.users.get(user.id).used_bytes, 39 + 9 + 5);
  assert.ok(deps.upstreamSock.closed, "upstream closed with the client");
});

test("proxy rejects unknown UUID, disabled user, expired user, UDP command", async () => {
  async function attempt(overUser, headerOpts, headerUuid) {
    const { env } = proxyEnv(overUser);
    const deps = proxyDeps();
    const mdb = new MeteredDb(env.DB);
    const res = await handleProxyUpgrade(wsReq("/vless"), mdb, {}, deps);
    const client = res.webSocket;
    const server = client.peer;
    client.send(vlessHeader(headerUuid || PROXY_USER_UUID, headerOpts));
    await tick(30);
    return { deps, server, env };
  }
  // unknown UUID: the header UUID is not any panel user's UUID
  let r = await attempt({}, {}, "99999999-8888-7777-6666-555555555555");
  assert.equal(r.deps.upstreamSock, null, "no upstream for an unknown UUID");
  assert.ok(r.server.closed, "connection closed");
  // disabled user
  r = await attempt({ enabled: 0 });
  assert.equal(r.deps.upstreamSock, null);
  assert.ok(r.server.closed);
  // expired user
  r = await attempt({ expiry_ms: Date.now() - 1000 });
  assert.equal(r.deps.upstreamSock, null);
  assert.ok(r.server.closed);
  // UDP command (parses, but the proxy only speaks TCP)
  r = await attempt({}, { command: 2 });
  assert.equal(r.deps.upstreamSock, null);
  assert.ok(r.server.closed);
});

test("proxy cuts off at the GB cap and counts the bytes", async () => {
  const { env, user } = proxyEnv({ gb_limit_bytes: 30, used_bytes: 0 });
  const deps = proxyDeps();
  const mdb = new MeteredDb(env.DB);
  const res = await handleProxyUpgrade(wsReq("/vless"), mdb, {}, deps);
  const client = res.webSocket;
  const server = client.peer;
  client.send(vlessHeader(PROXY_USER_UUID, { payload: "hello" })); // 39 bytes > 30 cap
  await tick();
  deps.upstreamSock.open();
  await tick(30);
  assert.ok(server.closed, "connection cut when the cap is reached");
  assert.ok(env.DB.users.get(user.id).used_bytes > 0, "bytes were still counted");
});

/* --- direct mode (Worker as its own VLESS endpoint) --- */

/* Stub for a Cloudflare TCP socket (cloudflare:sockets): readable and
 * writable streams, an already-resolved `opened`, a `closed` promise
 * that resolves on close(). pushFromTarget() feeds bytes the target
 * would send back. */
class StubTcpSocket {
  constructor() {
    this.written = [];
    this.dial = null;
    this.closeCalled = false;
    this.opened = Promise.resolve();
    let resolveClosed;
    this.closed = new Promise((r) => { resolveClosed = r; });
    this._resolveClosed = resolveClosed;
    this._push = null;
    this._closeStream = null;
    this.readable = new ReadableStream({
      start: (c) => {
        this._push = (chunk) => c.enqueue(new Uint8Array(chunk));
        this._closeStream = () => { try { c.close(); } catch { /* ignore */ } };
      },
    });
    this.writable = new WritableStream({
      write: (chunk) => { this.written.push(Buffer.from(chunk)); },
    });
  }
  pushFromTarget(data) {
    if (this._push) this._push(Buffer.from(data));
  }
  close() {
    if (this.closeCalled) return;
    this.closeCalled = true;
    try { if (this._closeStream) this._closeStream(); } catch { /* ignore */ }
    this._resolveClosed();
  }
}

function directEnv(overUser = {}) {
  const env = freshEnv();
  const user = {
    id: "u-direct", email: "direct@example", uuid: PROXY_USER_UUID,
    protocol: "vless", gb_limit_bytes: 10 * 1073741824, used_bytes: 0,
    expiry_ms: Date.now() + 86400000, enabled: 1,
    created_ms: Date.now(), sub_token: "aabbccddeeff0011",
    ...overUser,
  };
  env.DB.users.set(user.id, user);
  // direct_enabled defaults to "1"; the tunnel stays off here.
  return { env, user };
}

function directDeps() {
  let tcpSock = null;
  let dial = null;
  return {
    get tcpSock() { return tcpSock; },
    get dial() { return dial; },
    createPair: stubPair,
    createSocket: async (opts) => {
      dial = opts;
      tcpSock = new StubTcpSocket();
      tcpSock.dial = opts;
      return tcpSock;
    },
  };
}

test("direct e2e with stubs: auth, TCP dial, echo, byte counting", async () => {
  const { env, user } = directEnv();
  const deps = directDeps();
  const mdb = new MeteredDb(env.DB);
  const res = await handleDirectUpgrade(wsReq("/vless"), mdb, {}, deps);
  assert.equal(res.proxyStatus, 101, "Node cannot build a real 101 Response; the socket rides along");
  assert.ok(res.webSocket, "client socket is attached");
  const client = res.webSocket;
  const server = client.peer;
  assert.ok(server.accepted, "server side accepted");

  const first = vlessHeader(PROXY_USER_UUID, { payload: "hello" });
  client.send(first);
  await tick();
  assert.ok(deps.tcpSock, "TCP socket created after auth");
  assert.deepEqual(deps.dial, { hostname: "example.com", port: 443 });
  // the 2-byte VLESS response header reaches the client
  assert.ok(server.sent.some((b) => Buffer.from(b).equals(Buffer.from([0, 0]))),
    "client got the 2-byte VLESS response");
  // only the payload (not the VLESS header) was written to the target
  assert.deepEqual(deps.tcpSock.written.map((b) => b.toString()), ["hello"]);

  // target -> client
  deps.tcpSock.pushFromTarget("world");
  await tick();
  assert.ok(server.sent.some((b) => Buffer.from(b).toString() === "world"),
    "target data reached the client");

  // client -> target after open
  client.send(Buffer.from("more data"));
  await tick();
  assert.ok(deps.tcpSock.written.some((b) => b.toString() === "more data"));

  // close flushes: 5 (hello) + 5 (world) + 9 (more data) = 19
  client.close();
  await tick(30);
  assert.equal(env.DB.users.get(user.id).used_bytes, 19);
  assert.ok(deps.tcpSock.closeCalled, "TCP socket closed with the client");
});

test("direct rejects unknown UUID, disabled user, expired user, UDP command", async () => {
  async function attempt(overUser, headerOpts, headerUuid) {
    const { env } = directEnv(overUser);
    const deps = directDeps();
    const mdb = new MeteredDb(env.DB);
    const res = await handleDirectUpgrade(wsReq("/vless"), mdb, {}, deps);
    const client = res.webSocket;
    const server = client.peer;
    client.send(vlessHeader(headerUuid || PROXY_USER_UUID, headerOpts));
    await tick(30);
    return { deps, server, env };
  }
  // unknown UUID: the header UUID is not any panel user's UUID
  let r = await attempt({}, {}, "99999999-8888-7777-6666-555555555555");
  assert.equal(r.deps.tcpSock, null, "no dial for an unknown UUID");
  assert.ok(r.server.closed, "connection closed");
  // disabled user
  r = await attempt({ enabled: 0 });
  assert.equal(r.deps.tcpSock, null);
  assert.ok(r.server.closed);
  // expired user
  r = await attempt({ expiry_ms: Date.now() - 1000 });
  assert.equal(r.deps.tcpSock, null);
  assert.ok(r.server.closed);
  // UDP command (parses, but direct mode only speaks TCP)
  r = await attempt({}, { command: 2 });
  assert.equal(r.deps.tcpSock, null);
  assert.ok(r.server.closed);
});

test("direct cuts off at the GB cap and counts the bytes", async () => {
  const { env, user } = directEnv({ gb_limit_bytes: 9, used_bytes: 0 });
  const deps = directDeps();
  const mdb = new MeteredDb(env.DB);
  const res = await handleDirectUpgrade(wsReq("/vless"), mdb, {}, deps);
  const client = res.webSocket;
  const server = client.peer;
  client.send(vlessHeader(PROXY_USER_UUID, { payload: "hello" })); // 5 bytes
  await tick();
  client.send(Buffer.from("more data")); // 5 + 9 = 14 > 9 cap
  await tick(30);
  assert.ok(server.closed, "connection cut when the cap is reached");
  assert.ok(env.DB.users.get(user.id).used_bytes > 0, "bytes were still counted");
});

test("direct routing: disabled -> null, wrong path -> null", async () => {
  const { env } = directEnv();
  const deps = directDeps();
  const mdb = new MeteredDb(env.DB);
  env.DB.settings.set("direct_enabled", "0");
  assert.equal(await handleDirectUpgrade(wsReq("/vless"), mdb, {}, deps), null);
  env.DB.settings.set("direct_enabled", "1");
  assert.equal(await handleDirectUpgrade(wsReq("/other"), mdb, {}, deps), null);
});

test("settings: direct_enabled defaults on, saves, and shows in status", async () => {
  const { env, cookie } = await setupAuthed();
  const s = await jsonBody(await call(env, req("/api/settings", { cookie })));
  assert.equal(s.direct_enabled, "1", "direct is on by default");
  const saved = await call(env, req("/api/settings", {
    method: "POST", body: { direct_enabled: "0" }, cookie,
  }));
  assert.equal(saved.status, 200);
  const st = await jsonBody(await call(env, req("/api/status", { cookie })));
  assert.equal(st.direct.enabled, false);
});

/* ---------------- UI: new Feature A/B markers ---------------- */

test("UI contains the auto-clean-IP and tunnel controls", async () => {
  const env = freshEnv();
  const home = await call(env, req("/"));
  const html = await home.text();
  // Feature A: dashboard clean-IP card + scanner pick-best + settings toggle
  assert.match(html, /id="dashCleanIp"/);
  assert.match(html, /id="dashCleanMs"/);
  assert.match(html, /id="autoCleanBox"/);
  assert.match(html, /id="pickBestBtn"/);
  assert.match(html, /id="sAutoClean"/);
  assert.match(html, /id="sCleanMs"/);
  assert.match(html, /pickBestCleanIp/);
  assert.match(html, /runAutoCleanCheck/);
  // Feature B: tunnel section in settings + dashboard indicator
  assert.match(html, /id="dashProxy"/);
  assert.match(html, /id="pEnabled"/);
  assert.match(html, /id="pHost"/);
  assert.match(html, /id="pPort"/);
  assert.match(html, /id="pPath"/);
  assert.match(html, /id="pTls"/);
  assert.match(html, /id="pUuid"/);
  assert.match(html, /id="saveProxyBtn"/);
  // Direct mode (v0.4.0): settings toggle + dashboard indicator
  assert.match(html, /id="dEnabled"/);
  assert.match(html, /id="saveDirectBtn"/);
  assert.match(html, /directOn/);
  // both languages carry the new strings
  assert.match(html, /tunnelOn/);
  assert.match(html, /pickedBest/);
});

/* ---------------- UI smoke: script runs against a stub DOM ---------------- */

test("UI script runs: dashboard fills clean-IP + tunnel, settings fill, pick-best", async () => {
  const env = freshEnv();
  const html = await (await call(env, req("/"))).text();
  const script = html.match(/<script>\n([\s\S]*?)<\/script>/)[1];
  assert.ok(script, "inline script present");

  function makeEl(id) {
    const classes = new Set();
    return {
      id,
      textContent: "",
      innerHTML: "",
      value: "",
      checked: false,
      style: {},
      dataset: {},
      classList: {
        add(c) { classes.add(c); },
        remove(c) { classes.delete(c); },
        toggle(c, f) {
          if (f === undefined) { classes.has(c) ? classes.delete(c) : classes.add(c); }
          else if (f) classes.add(c); else classes.delete(c);
        },
        contains(c) { return classes.has(c); },
      },
      addEventListener() {},
      set onclick(fn) { this._onclick = fn; },
      get onclick() { return this._onclick; },
    };
  }
  const els = {};
  const documentStub = {
    getElementById(id) { return (els[id] ||= makeEl(id)); },
    querySelectorAll() { return []; },
    createElement() { return makeEl("x"); },
    documentElement: { lang: "fa", dir: "rtl" },
    body: { appendChild() {}, removeChild() {} },
  };
  // the scanner box starts hidden in the real HTML
  els.autoCleanBox = makeEl("autoCleanBox");
  els.autoCleanBox.classList.add("hidden");

  const settingsBody = {
    custom_domain: "panel.example.com", ws_path: "/vless",
    clean_ip: "104.16.0.1", auto_clean_ip: "1", clean_ip_ms: "42",
    proxy_enabled: "1", upstream_host: "up.example.com",
    upstream_port: "443", upstream_path: "/vless", upstream_tls: "1",
    upstream_uuid: BRIDGE_UUID,
  };
  async function fetchStub(url) {
    const path = String(url).split("?")[0];
    const bodies = {
      "/api/config-public": { setupNeeded: false, version: "0.4.0" },
      "/api/me": { authed: true, setupNeeded: false },
      "/api/status": {
        quota: { requests: 10, requestsLimit: 100000, requestsPct: 0,
          d1Reads: 5, d1ReadsLimit: 5000000, d1ReadsPct: 0,
          d1Writes: 2, d1WritesLimit: 100000, d1WritesPct: 0, warnings: [] },
        users: { count: 3, usedBytes: 1234 },
        cleanIp: { ip: "104.16.0.1", ms: 42, auto: false },
        proxy: { enabled: true, upstream: "up.example.com:443" },
      },
      "/api/settings": settingsBody,
    };
    return { status: 200, json: async () => bodies[path] || {} };
  }

  const fns = new Function("document", "fetch", "performance", "location",
    "navigator", "setTimeout", "clearTimeout",
    script + "\n;return {refreshAutoCleanBox: refreshAutoCleanBox,"
    + "pickBestCleanIp: pickBestCleanIp, loadSettings: loadSettings,"
    + "loadDash: loadDash, testIpLatency: testIpLatency};")(
    documentStub, fetchStub, performance,
    { origin: "https://panel.test" }, {},
    setTimeout, clearTimeout);
  await tick(30); // let boot() -> loadDash() finish

  // dashboard filled from /api/status (auto=false here, so no background run)
  assert.equal(String(els.dashUsers.textContent), "3");
  assert.equal(els.dashCleanIp.textContent, "104.16.0.1");
  assert.match(els.dashCleanMs.textContent, /42 ms/);
  assert.match(els.dashProxy.textContent, /up\.example\.com:443/);
  assert.ok(els.autoCleanBox.classList.contains("hidden"),
    "pick-best box stays hidden while auto mode is off");

  // toggling the auto box works
  fns.refreshAutoCleanBox(true);
  assert.ok(!els.autoCleanBox.classList.contains("hidden"));
  fns.refreshAutoCleanBox(false);
  assert.ok(els.autoCleanBox.classList.contains("hidden"));

  // settings fill (including the new tunnel fields)
  fns.loadSettings();
  await tick(30);
  assert.equal(els.sDomain.value, "panel.example.com");
  assert.equal(els.sClean.value, "104.16.0.1");
  assert.equal(els.sAutoClean.checked, true);
  assert.match(els.sCleanMs.textContent, /42/);
  assert.equal(els.pEnabled.checked, true);
  assert.equal(els.pHost.value, "up.example.com");
  assert.equal(els.pPort.value, "443");
  assert.equal(els.pPath.value, "/vless");
  assert.equal(els.pTls.checked, true);
  assert.equal(els.pUuid.value, BRIDGE_UUID);
  assert.ok(!els.autoCleanBox.classList.contains("hidden"),
    "settings with auto on shows the pick-best box");

  // pick-best mechanics: stub fetch resolves instantly, so the first
  // candidate wins; the point is the flow runs and returns an IP + ms.
  const best = await fns.pickBestCleanIp();
  assert.ok(best && typeof best.ip === "string" && typeof best.ms === "number");
  assert.ok(best.ms >= 0);
  const one = await fns.testIpLatency("104.16.0.1");
  assert.ok(typeof one === "number" && one >= 0);
});

/* ---------------- UI fixes: row handlers, copy, radar, usage table ---------------- */
/* Regression tests for the bugs Mori reported (Dec 2026): the users-table
 * row buttons did nothing (the UUID was passed unquoted into the inline
 * onclick handler, so every click was a SyntaxError), copy had no
 * fallback when clipboard.writeText rejected and no feedback, the
 * scanner had no radar animation, and the usage table had no totals. */

const FIX_USER_A = {
  id: "550e8400-e29b-41d4-a716-446655440000",
  email: "user1", protocol: "vless",
  uuid: "11111111-2222-3333-4444-555555555555",
  gb_limit_bytes: 10 * 1073741824, used_bytes: 1073741824,
  expiry_ms: Date.now() + 30 * 86400000, enabled: true,
  sub_token: "aabbccddeeff0011",
  link: "vless://11111111-2222-3333-4444-555555555555@panel.test:443"
    + "?encryption=none&security=tls&sni=panel.test&type=ws&path=%2Fvless#user1",
};
const FIX_USER_B = {
  id: "660e8400-e29b-41d4-a716-446655440001",
  email: "user2", protocol: "trojan",
  uuid: "22222222-3333-4444-5555-666666666666",
  gb_limit_bytes: 0, used_bytes: 2 * 1073741824,
  expiry_ms: Date.now() + 10 * 86400000, enabled: true,
  sub_token: "bbccddeeff001122",
  link: "trojan://22222222-3333-4444-5555-666666666666@panel.test:443"
    + "?security=tls&sni=panel.test&type=ws&path=%2Fvless#user2",
};

/* A stub DOM rich enough to run the real UI script end to end:
 * boot() -> loadDash() -> renderClean(), loadUsers(), the create form,
 * row buttons, modal, copy (clipboard + textarea fallback), radar. */
function makeFixEl(id) {
  const classes = new Set();
  const el = {
    id,
    textContent: "",
    innerHTML: "",
    value: "",
    checked: false,
    style: {},
    dataset: {},
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      toggle(c, f) {
        if (f === undefined) { classes.has(c) ? classes.delete(c) : classes.add(c); }
        else if (f) classes.add(c); else classes.delete(c);
      },
      contains(c) { return classes.has(c); },
    },
    addEventListener() {},
    select() {},
    focus() {},
    set onclick(fn) { this._onclick = fn; },
    get onclick() { return this._onclick; },
  };
  return el;
}

function makeFixHarness({ clipboardMode = "ok" } = {}) {
  const els = {};
  const calls = [];
  let execCommandCalls = 0;
  let execCommandResult = true;
  const users = [structuredClone(FIX_USER_A), structuredClone(FIX_USER_B)];
  const documentStub = {
    getElementById(id) { return (els[id] ||= makeFixEl(id)); },
    querySelectorAll() { return []; },
    createElement() { return makeFixEl("x"); },
    documentElement: { lang: "fa", dir: "rtl" },
    body: { appendChild() {}, removeChild() {} },
    execCommand() { execCommandCalls++; return execCommandResult; },
  };
  const navigatorStub = {
    clipboard: clipboardMode === "absent" ? undefined : {
      writeText: async (s) => {
        calls.push({ kind: "clipboard", text: s });
        if (clipboardMode === "reject") throw new Error("denied");
      },
    },
  };
  async function fetchStub(url, opts = {}) {
    const method = opts.method || "GET";
    const path = String(url).split("?")[0];
    calls.push({ kind: "fetch", method, path });
    const ok = (status, body) => ({
      status, json: async () => body,
    });
    if (path === "/api/config-public") {
      return ok(200, { setupNeeded: false, version: "0.4.0" });
    }
    if (path === "/api/me") {
      return ok(200, { authed: true, setupNeeded: false });
    }
    if (path === "/api/status") {
      return ok(200, {
        quota: { requests: 10, requestsLimit: 100000, requestsPct: 0,
          d1Reads: 5, d1ReadsLimit: 5000000, d1ReadsPct: 0,
          d1Writes: 2, d1WritesLimit: 100000, d1WritesPct: 0, warnings: [] },
        users: { count: users.length,
          usedBytes: users.reduce((a, u) => a + u.used_bytes, 0) },
        cleanIp: { ip: "", ms: null, auto: false },
        proxy: { enabled: false, upstream: "" },
      });
    }
    if (path === "/api/users" && method === "GET") {
      return ok(200, { users });
    }
    if (path === "/api/users" && method === "POST") {
      const body = JSON.parse(opts.body);
      const nu = {
        id: "770e8400-e29b-41d4-a716-446655440002",
        email: body.email, protocol: body.protocol || "vless",
        uuid: "33333333-4444-5555-6666-777777777777",
        gb_limit_bytes: Number(body.gb) * 1073741824, used_bytes: 0,
        expiry_ms: Date.now() + Number(body.days) * 86400000, enabled: true,
        sub_token: "ccddeeff00112233",
        link: "vless://33333333-4444-5555-6666-777777777777@panel.test:443"
          + "?encryption=none&security=tls&sni=panel.test&type=ws&path=%2Fvless#new1",
      };
      users.push(nu);
      return ok(201, { user: nu });
    }
    if (path.startsWith("/api/users/") && method === "DELETE") {
      const id = decodeURIComponent(path.slice("/api/users/".length));
      const i = users.findIndex((u) => u.id === id);
      if (i >= 0) users.splice(i, 1);
      return ok(200, { ok: true });
    }
    if (path.startsWith("/api/users/") && method === "POST") {
      return ok(200, { ok: true });
    }
    // FRONTED hosts for runScan / pick-best: any dummy response works,
    // the code only measures time-to-settle.
    return ok(200, {});
  }
  return {
    els, calls, users,
    documentStub, navigatorStub, fetchStub,
    get execCommandCalls() { return execCommandCalls; },
    set execCommandResult(v) { execCommandResult = v; },
  };
}

async function runFixScript(h) {
  const env = freshEnv();
  const html = await (await call(env, req("/"))).text();
  const script = html.match(/<script>\n([\s\S]*?)<\/script>/)[1];
  const fns = new Function("document", "fetch", "performance", "location",
    "navigator", "setTimeout", "clearTimeout", "prompt", "confirm",
    script + "\n;return {loadUsers: loadUsers, renderUsers: renderUsers,"
    + "openUser: openUser, delUser: delUser, copyText: copyText,"
    + "copyFallback: copyFallback, runScan: runScan, showRadar: showRadar,"
    + "toast: toast, loadDash: loadDash};")(
    h.documentStub, h.fetchStub, performance,
    { origin: "https://panel.test" }, h.navigatorStub,
    setTimeout, clearTimeout,
    () => "30", () => true);
  await tick(30); // boot() -> loadDash() finishes
  return fns;
}

test("UI fix: row buttons are quoted and compile; delete calls the API and refreshes the table", async () => {
  const h = makeFixHarness();
  const fns = await runFixScript(h);
  await fns.loadUsers();
  await tick(20);
  const rowHtml = h.els.usersBody.innerHTML;
  assert.match(rowHtml, /user1/);
  assert.match(rowHtml, /user2/);
  // every inline handler in the generated rows must compile (the bug was
  // unquoted UUIDs: openUser(550e8400-...) is a SyntaxError in a browser)
  const handlers = [...rowHtml.matchAll(/onclick='([^']*)'/g)].map((m) => m[1]);
  assert.equal(handlers.length, 10, "5 buttons x 2 users");
  for (const src of handlers) {
    assert.doesNotThrow(() => new Function(src), "handler must compile: " + src);
    assert.match(src, /"550e8400-e29b-41d4-a716-446655440000"|"660e8400-e29b-41d4-a716-446655440001"/,
      "UUID is passed quoted: " + src);
  }
  assert.ok(handlers.some((s) => s.startsWith('delUser("')));
  assert.ok(handlers.some((s) => s.startsWith('openUser("')));
  // clicking delete (via the real delUser) removes the user and reloads
  const before = h.calls.length;
  fns.delUser(FIX_USER_A.id);
  await tick(30);
  assert.ok(h.calls.slice(before).some((c) => c.kind === "fetch"
    && c.method === "DELETE" && c.path === "/api/users/" + FIX_USER_A.id),
    "DELETE /api/users/<id> was called");
  assert.equal(h.users.length, 1, "user removed from the list");
  assert.doesNotMatch(h.els.usersBody.innerHTML, /user1/);
  assert.match(h.els.usersBody.innerHTML, /user2/);
});

test("UI fix: create opens the new user's modal with its config link", async () => {
  const h = makeFixHarness();
  const fns = await runFixScript(h);
  await fns.loadUsers();
  await tick(20);
  h.documentStub.getElementById("fEmail").value = "new1";
  h.documentStub.getElementById("fProto").value = "vless";
  h.documentStub.getElementById("fGb").value = "10";
  h.documentStub.getElementById("fDays").value = "30";
  assert.ok(h.els.createBtn.onclick, "create button is wired");
  h.els.createBtn.onclick();
  await tick(40);
  assert.equal(h.els.modalTitle.textContent, "new1");
  assert.ok(!h.els.modal.classList.contains("hidden"), "modal opens after create");
  assert.match(h.els.modalBody.innerHTML, /vless:\/\//);
  assert.match(h.els.modalBody.innerHTML, /33333333-4444-5555-6666-777777777777/);
  // the modal copy buttons compile too
  const handlers = [...h.els.modalBody.innerHTML.matchAll(/onclick='([^']*)'/g)].map((m) => m[1]);
  assert.ok(handlers.length >= 2);
  for (const src of handlers) {
    assert.doesNotThrow(() => new Function(src), "modal handler must compile: " + src);
  }
});

test("UI fix: copy falls back when clipboard rejects, and always shows a toast", async () => {
  // clipboard rejects (e.g. in-app webview / iframe): textarea fallback runs
  const h = makeFixHarness({ clipboardMode: "reject" });
  const fns = await runFixScript(h);
  fns.copyText("vless://example");
  await tick(20);
  assert.equal(h.execCommandCalls, 1, "fallback execCommand ran after clipboard rejection");
  assert.equal(h.els.toast.textContent, "کپی شد ✓");
  assert.ok(!h.els.toast.classList.contains("hidden"), "toast is visible");
  // clipboard works: no fallback, same toast
  const h2 = makeFixHarness({ clipboardMode: "ok" });
  const fns2 = await runFixScript(h2);
  fns2.copyText("vless://example");
  await tick(20);
  assert.equal(h2.execCommandCalls, 0, "no fallback when clipboard succeeds");
  assert.equal(h2.els.toast.textContent, "کپی شد ✓");
  // no clipboard API at all (old browser): fallback runs
  const h3 = makeFixHarness({ clipboardMode: "absent" });
  const fns3 = await runFixScript(h3);
  fns3.copyText("vless://example");
  await tick(20);
  assert.equal(h3.execCommandCalls, 1);
  assert.equal(h3.els.toast.textContent, "کپی شد ✓");
  // fallback also fails (execCommand returns false): failure toast, not silence
  const h4 = makeFixHarness({ clipboardMode: "reject" });
  h4.execCommandResult = false;
  const fns4 = await runFixScript(h4);
  fns4.copyText("vless://example");
  await tick(20);
  assert.match(h4.els.toast.textContent, /کپی نشد/);
});

test("UI fix: radar shows while scanning and hides when done", async () => {
  const h = makeFixHarness();
  const fns = await runFixScript(h);
  const env = freshEnv();
  const html = await (await call(env, req("/"))).text();
  assert.match(html, /id="radarBox" class="hidden"/);
  assert.match(html, /class="radar"/);
  assert.match(html, /@keyframes spin/);
  assert.match(html, /conic-gradient/);
  // radar starts hidden (the HTML ships it with class="hidden")
  const rb = h.documentStub.getElementById("radarBox");
  rb.classList.add("hidden");
  assert.ok(rb.classList.contains("hidden"));
  fns.runScan();
  assert.ok(!h.els.radarBox.classList.contains("hidden"), "radar visible during scan");
  assert.match(h.els.scanStatus.textContent, /در حال اسکن/);
  await tick(60);
  assert.ok(h.els.radarBox.classList.contains("hidden"), "radar hidden after scan");
  assert.match(h.els.scanStatus.textContent, /تمام شد/);
  assert.match(h.els.scanBody.innerHTML, /cloudflare\.com/);
  // showRadar toggles directly too
  fns.showRadar(true);
  assert.ok(!h.els.radarBox.classList.contains("hidden"));
  fns.showRadar(false);
  assert.ok(h.els.radarBox.classList.contains("hidden"));
});

test("UI fix: usage table has a totals footer with summed usage", async () => {
  const h = makeFixHarness();
  const fns = await runFixScript(h);
  await fns.loadUsers();
  await tick(20);
  const foot = h.els.usersFoot.innerHTML;
  assert.match(foot, /مجموع/);
  assert.match(foot, /\(2\)/);
  // 1 GB + 2 GB used = 3.0 GB; cap 10 GB (user2 is unlimited)
  assert.match(foot, /3\.0 GB/);
  assert.match(foot, /10\.0 GB/);
  // after deleting user1 the totals follow the table
  fns.delUser(FIX_USER_A.id);
  await tick(30);
  const foot2 = h.els.usersFoot.innerHTML;
  assert.match(foot2, /\(1\)/);
  assert.match(foot2, /2\.0 GB/);
  assert.match(foot2, /نامحدود/);
});
