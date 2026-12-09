-- Tunnelify Panel (serverless) — D1 schema.
-- Apply with:  npx wrangler d1 execute tunnelify-panel-db --file=schema.sql

CREATE TABLE IF NOT EXISTS users (
  id              TEXT PRIMARY KEY,
  email           TEXT NOT NULL UNIQUE,
  uuid            TEXT NOT NULL,
  protocol        TEXT NOT NULL DEFAULT 'vless',
  gb_limit_bytes  INTEGER NOT NULL DEFAULT 0,
  used_bytes      INTEGER NOT NULL DEFAULT 0,
  expiry_ms       INTEGER NOT NULL,
  enabled         INTEGER NOT NULL DEFAULT 1,
  created_ms      INTEGER NOT NULL,
  sub_token       TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS daily_stats (
  date       TEXT PRIMARY KEY,
  requests  INTEGER NOT NULL DEFAULT 0,
  d1_reads  INTEGER NOT NULL DEFAULT 0,
  d1_writes INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
