/* Minimal WebSocket tail client for a Cloudflare Workers tail.
 * Connects through the egress CONNECT proxy, reads tail events as JSON,
 * and triggers a few requests against the Worker while listening.
 * Usage: node tail-client.js <tail-id>  (writes events to stdout)
 * The tail id/URL come from POST .../workers/scripts/<name>/tails.
 */
const net = require("net");
const tls = require("tls");
const crypto = require("crypto");
const { execFile } = require("child_process");

const TAIL_ID = process.argv[2];
const HOST = "tail.developers.workers.dev";
const PATH = "/" + TAIL_ID;
const PROXY_HOST = "198.19.0.1";
const PROXY_PORT = 3128;

function wsFrameEncode(text) {
  const payload = Buffer.from(text, "utf8");
  const mask = crypto.randomBytes(4);
  let header;
  if (payload.length < 126) {
    header = Buffer.from([0x81, 0x80 | payload.length]);
  } else if (payload.length < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81; header[1] = 0x80 | 126;
    header.writeUInt16BE(payload.length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81; header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(payload.length), 2);
  }
  const masked = Buffer.from(payload);
  for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i % 4];
  return Buffer.concat([header, mask, masked]);
}

const sock = net.connect(PROXY_PORT, PROXY_HOST, () => {
  sock.write(
    `CONNECT ${HOST}:443 HTTP/1.1\r\nHost: ${HOST}:443\r\n\r\n`);
});
let stage = "connect";
let buf = Buffer.alloc(0);
let tlsSock = null;

sock.on("data", (chunk) => {
  buf = Buffer.concat([buf, chunk]);
  if (stage === "connect") {
    const idx = buf.indexOf("\r\n\r\n");
    if (idx === -1) return;
    const head = buf.slice(0, idx).toString();
    if (!head.startsWith("HTTP/1.1 200")) {
      console.log("PROXY FAIL:", head.split("\r\n")[0]);
      process.exit(1);
    }
    buf = buf.slice(idx + 4);
    stage = "tls";
    tlsSock = tls.connect({ socket: sock, servername: HOST }, () => {
      const key = crypto.randomBytes(16).toString("base64");
      const fs = require("fs");
      let auth = "";
      try { auth = fs.readFileSync("/tmp/tail-bearer.txt", "utf8").trim(); } catch {}
      const authLine = auth ? `Authorization: Bearer ${auth}\r\n` : "";
      tlsSock.write(
        `GET ${PATH} HTTP/1.1\r\nHost: ${HOST}\r\n` +
        authLine +
        `Origin: https://dash.cloudflare.com\r\n` +
        `User-Agent: wrangler/4.172.1\r\n` +
        `Upgrade: websocket\r\nConnection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`);
      stage = "ws-handshake";
    });
    tlsSock.on("data", onTlsData);
    tlsSock.on("error", (e) => { console.log("TLS ERROR:", e.message); process.exit(1); });
  }
});
sock.on("error", (e) => { console.log("PROXY ERROR:", e.message); process.exit(1); });

function onTlsData(chunk) {
  buf = Buffer.concat([buf, chunk]);
  if (stage === "ws-handshake") {
    const idx = buf.indexOf("\r\n\r\n");
    if (idx === -1) return;
    const head = buf.slice(0, idx).toString();
    console.log("WS HANDSHAKE:", head.split("\r\n")[0]);
    if (!head.includes("101")) { console.log(head); process.exit(1); }
    buf = buf.slice(idx + 4);
    stage = "frames";
    console.log("TAIL CONNECTED — triggering requests...");
    triggerRequests();
    setTimeout(() => { console.log("TAIL DONE"); process.exit(0); }, 15000);
  }
  if (stage === "frames") {
    while (true) {
      if (buf.length < 2) return;
      const b0 = buf[0], b1 = buf[1];
      const opcode = b0 & 0x0f;
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      if (buf.length < off + len) return;
      const payload = buf.slice(off, off + len);
      buf = buf.slice(off + len);
      if (opcode === 0x9) { // ping -> pong
        const pong = Buffer.from([0x8a, 0x80, 0, 0, 0, 0]);
        tlsSock.write(pong);
      } else if (opcode === 0x1) {
        console.log("EVENT:", payload.toString("utf8").slice(0, 2000));
      } else if (opcode === 0x8) {
        console.log("WS CLOSED by server");
        process.exit(0);
      }
    }
  }
}

function triggerRequests() {
  const urls = [
    "https://tunnelify-less.tunnelify.workers.dev/api/config-public",
    "https://tunnelify-less.tunnelify.workers.dev/",
    "https://panel.eliteconnection.shop/api/config-public",
  ];
  for (const u of urls) {
    execFile("curl", ["-s", "-o", "/dev/null", "--max-time", "10", u],
      () => {});
  }
}
