use chrono::{DateTime, Utc};
use pf_core::{CheckResult, CheckedNode, CoreError, CoreResult, IpType, NodeIR, UnlockFlags};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;
use tracing::info;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunHistoryRecord {
    pub id: i64,
    pub started_at: String,
    pub finished_at: String,
    pub collected_count: i64,
    pub deduped_count: i64,
    pub alive_count: i64,
}

/// SQLite 持久化存储：记录节点检测结果、EMA 历史评分与 N7 生命周期 strike 账本
#[derive(Clone)]
pub struct NodeStore {
    pool: SqlitePool,
}

impl NodeStore {
    pub async fn connect(db_url: &str) -> CoreResult<Self> {
        if let Some(raw_path) = db_url.strip_prefix("sqlite://") {
            let path_part = raw_path.split('?').next().unwrap_or(raw_path);
            if let Some(parent) = std::path::Path::new(path_part).parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
            }
        }

        let opts = SqliteConnectOptions::from_str(db_url)
            .map_err(|e| CoreError::Storage(e.to_string()))?
            .create_if_missing(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(opts)
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| CoreError::Storage(format!("migration failed: {e}")))?;

        info!(db_url, "connected to SQLite storage and verified migrations");
        Ok(Self { pool })
    }

    /// 批量写入本轮验证通过的节点（重置 fail_count = 0，EMA 平滑更新历史评分）
    /// 同时将本轮未通过验证的旧节点 fail_count + 1（N7 strike 账本，连续失败 >=3 自动冷宫）
    pub async fn upsert_checked_nodes(&self, nodes: &[CheckedNode]) -> CoreResult<usize> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let now = Utc::now().to_rfc3339();
        let mut alive_fps = HashSet::with_capacity(nodes.len());

        // 先对所有活跃库内节点 fail_count + 1，下面对本轮存活节点清零
        sqlx::query("UPDATE nodes SET fail_count = fail_count + 1 WHERE fail_count < 10")
            .execute(&mut *tx)
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        for item in nodes {
            let fp_hex = hex::encode(item.node.fingerprint);
            alive_fps.insert(fp_hex.clone());
            let proto_json = serde_json::to_string(&item.node.protocol)
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            let node_json = serde_json::to_string(&*item.node)
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            let ip_type = format!("{:?}", item.result.ip_type).to_lowercase();

            sqlx::query(
                r#"
                INSERT INTO nodes (
                    fingerprint, name, source, server, port,
                    protocol_json, node_json,
                    tcp_latency_ms, http_latency_ms, download_mbps,
                    exit_ip, country_code, asn, ip_type, unlock_bits,
                    score, ema_score, success_runs, fail_count, first_seen_at, last_checked_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?16, 1, 0, ?17, ?17)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    name = excluded.name,
                    tcp_latency_ms = excluded.tcp_latency_ms,
                    http_latency_ms = excluded.http_latency_ms,
                    download_mbps = excluded.download_mbps,
                    exit_ip = excluded.exit_ip,
                    country_code = excluded.country_code,
                    asn = excluded.asn,
                    ip_type = excluded.ip_type,
                    unlock_bits = excluded.unlock_bits,
                    score = excluded.score,
                    ema_score = ROUND(0.7 * excluded.score + 0.3 * nodes.ema_score, 2),
                    success_runs = nodes.success_runs + 1,
                    fail_count = 0,
                    first_seen_at = COALESCE(nodes.first_seen_at, excluded.first_seen_at),
                    last_checked_at = excluded.last_checked_at
                "#,
            )
            .bind(&fp_hex)
            .bind(&item.node.name)
            .bind(&item.node.source)
            .bind(&item.node.server)
            .bind(item.node.port as i64)
            .bind(&proto_json)
            .bind(&node_json)
            .bind(item.result.tcp_latency_ms.map(|v| v as i64))
            .bind(item.result.http_latency_ms.map(|v| v as i64))
            .bind(item.result.download_mbps.map(|v| v as f64))
            .bind(&item.result.exit_ip)
            .bind(&item.result.country_code)
            .bind(item.result.asn.map(|v| v as i64))
            .bind(&ip_type)
            .bind(item.result.unlocks.bits() as i64)
            .bind(item.result.score as f64)
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(alive_fps.len())
    }

    /// N7: 仅加载未入冷宫（fail_count < 3）且历史表现稳定的节点，优先稳定老节点
    pub async fn load_top_nodes(&self, limit: usize) -> CoreResult<Vec<CheckedNode>> {
        let rows = sqlx::query(
            r#"
            SELECT node_json, tcp_latency_ms, http_latency_ms, download_mbps,
                   exit_ip, country_code, asn, ip_type, unlock_bits, ema_score, last_checked_at, success_runs
            FROM nodes
            WHERE fail_count < 3
            ORDER BY success_runs DESC, ema_score DESC, http_latency_ms ASC
            LIMIT ?1
            "#,
        )
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let node_json: String = row.get("node_json");
            let Ok(node) = serde_json::from_str::<NodeIR>(&node_json) else {
                continue;
            };
            let ip_type_str: String = row.get("ip_type");
            let ip_type = match ip_type_str.as_str() {
                "residential" => IpType::Residential,
                "isp" => IpType::Isp,
                "datacenter" => IpType::Datacenter,
                "mobile" => IpType::Mobile,
                _ => IpType::Unknown,
            };
            let unlock_bits: i64 = row.get("unlock_bits");
            let checked_at_str: String = row.get("last_checked_at");
            let checked_at = DateTime::parse_from_rfc3339(&checked_at_str)
                .ok()
                .map(|dt| dt.with_timezone(&Utc));

            let result = CheckResult {
                tcp_latency_ms: row.get::<Option<i64>, _>("tcp_latency_ms").map(|v| v as u32),
                http_latency_ms: row.get::<Option<i64>, _>("http_latency_ms").map(|v| v as u32),
                download_mbps: row.get::<Option<f64>, _>("download_mbps").map(|v| v as f32),
                exit_ip: row.get("exit_ip"),
                country_code: row.get("country_code"),
                asn: row.get::<Option<i64>, _>("asn").map(|v| v as u32),
                ip_type,
                unlocks: UnlockFlags::from_bits_truncate(unlock_bits as u64),
                score: row.get::<f64, _>("ema_score") as f32,
                checked_at,
                success_runs: row.get::<Option<i64>, _>("success_runs"),
            };

            out.push(CheckedNode {
                node: Arc::new(node),
                result,
                display_name: None,
            });
        }

        Ok(out)
    }

    /// R2: 批量查询节点历史通过轮数（fingerprint hex -> success_runs），供稳定核分层发布使用
    pub async fn success_runs_map(&self, fingerprints: &[pf_core::NodeFingerprint]) -> CoreResult<std::collections::HashMap<String, i64>> {
        use std::collections::HashMap;
        let mut out = HashMap::new();
        for chunk in fingerprints.chunks(400) {
            if chunk.is_empty() {
                continue;
            }
            let placeholders = vec!["?"; chunk.len()].join(",");
            let sql = format!(
                "SELECT fingerprint, success_runs FROM nodes WHERE fingerprint IN ({placeholders})"
            );
            let mut q = sqlx::query(&sql);
            for fp in chunk {
                q = q.bind(hex::encode(fp));
            }
            let rows = q
                .fetch_all(&self.pool)
                .await
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            for row in rows {
                let fp: String = row.get("fingerprint");
                let runs: i64 = row.get("success_runs");
                out.insert(fp, runs);
            }
        }
        Ok(out)
    }

    pub async fn record_run(
        &self,
        started_at: DateTime<Utc>,
        finished_at: DateTime<Utc>,
        collected: usize,
        deduped: usize,
        alive: usize,
    ) -> CoreResult<()> {
        sqlx::query(
            r#"
            INSERT INTO run_history (started_at, finished_at, collected_count, deduped_count, alive_count)
            VALUES (?1, ?2, ?3, ?4, ?5)
            "#,
        )
        .bind(started_at.to_rfc3339())
        .bind(finished_at.to_rfc3339())
        .bind(collected as i64)
        .bind(deduped as i64)
        .bind(alive as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn recent_runs(&self, limit: usize) -> CoreResult<Vec<RunHistoryRecord>> {
        let rows = sqlx::query(
            r#"
            SELECT id, started_at, finished_at, collected_count, deduped_count, alive_count
            FROM run_history
            ORDER BY id DESC
            LIMIT ?1
            "#,
        )
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        Ok(rows
            .into_iter()
            .map(|r| RunHistoryRecord {
                id: r.get("id"),
                started_at: r.get("started_at"),
                finished_at: r.get("finished_at"),
                collected_count: r.get("collected_count"),
                deduped_count: r.get("deduped_count"),
                alive_count: r.get("alive_count"),
            })
            .collect())
    }
}
