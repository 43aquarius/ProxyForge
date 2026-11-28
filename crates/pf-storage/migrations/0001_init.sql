-- ProxyForge SQLite 初始化与历史评分表结构
CREATE TABLE IF NOT EXISTS nodes (
    fingerprint     TEXT PRIMARY KEY NOT NULL,
    name            TEXT NOT NULL,
    source          TEXT NOT NULL,
    server          TEXT NOT NULL,
    port            INTEGER NOT NULL,
    protocol_json   TEXT NOT NULL,
    node_json       TEXT NOT NULL,
    tcp_latency_ms  INTEGER,
    http_latency_ms INTEGER,
    download_mbps   REAL,
    exit_ip         TEXT,
    country_code    TEXT,
    asn             INTEGER,
    ip_type         TEXT NOT NULL DEFAULT 'unknown',
    unlock_bits     INTEGER NOT NULL DEFAULT 0,
    score           REAL NOT NULL DEFAULT 0.0,
    ema_score       REAL NOT NULL DEFAULT 0.0,
    success_runs    INTEGER NOT NULL DEFAULT 0,
    last_checked_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nodes_ema_score ON nodes (ema_score DESC);
CREATE INDEX IF NOT EXISTS idx_nodes_country ON nodes (country_code);

CREATE TABLE IF NOT EXISTS run_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at      TEXT NOT NULL,
    finished_at     TEXT NOT NULL,
    collected_count INTEGER NOT NULL,
    deduped_count   INTEGER NOT NULL,
    alive_count     INTEGER NOT NULL
);
