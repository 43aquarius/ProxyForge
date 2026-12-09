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
                    exit_ip, country_code, asn, ip_type, unlock_bits, ip_risk,
                    score, ema_score, success_runs, fail_count, first_seen_at, last_checked_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?17, 1, 0, ?18, ?18)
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
                    ip_risk = excluded.ip_risk,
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
            .bind(item.result.ip_risk.map(|v| v as i64))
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
                   exit_ip, country_code, asn, ip_type, unlock_bits, ip_risk, ema_score, last_checked_at, success_runs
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
                ip_risk: row.get::<Option<i64>, _>("ip_risk").map(|v| v as u8),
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

    /// v0.7.0 防自动删除：加载近 N 天内验证通过且未入冷宫的节点（排除本轮已存在指纹），
    /// 按“稳定轮数 / EMA / 延迟”择优，供保留合并进本轮发布集
    pub async fn load_recent_verified(
        &self,
        days: u32,
        limit: usize,
        exclude: &[pf_core::NodeFingerprint],
    ) -> CoreResult<Vec<CheckedNode>> {
        let cutoff = (Utc::now() - chrono::Duration::days(days as i64)).to_rfc3339();
        // 多取 exclude 数量，内存中过裖后截断（避免超大 NOT IN 语句）
        let fetch_limit = limit.saturating_add(exclude.len()).min(5000) as i64;
        let rows = sqlx::query(
            r#"
            SELECT fingerprint, node_json, tcp_latency_ms, http_latency_ms, download_mbps,
                   exit_ip, country_code, asn, ip_type, unlock_bits, ip_risk, ema_score, last_checked_at, success_runs
            FROM nodes
            WHERE fail_count < 3 AND last_checked_at >= ?1
            ORDER BY success_runs DESC, ema_score DESC, http_latency_ms ASC
            LIMIT ?2
            "#,
        )
        .bind(&cutoff)
        .bind(fetch_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        let exclude_set: HashSet<String> = exclude.iter().map(|fp| hex::encode(fp)).collect();
        let mut out = Vec::new();
        for row in rows {
            let fp_hex: String = row.get("fingerprint");
            if exclude_set.contains(&fp_hex) {
                continue;
            }
            if let Some(node) = row_to_checked_node(&row) {
                out.push(node);
                if out.len() >= limit {
                    break;
                }
            }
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

    /// G3/G2: 吸收外部输入时使用——与 upsert_checked_nodes 相同的写入语义，
    /// 但不给未参与本轮的库内节点 fail_count +1（外部吸收不应触发全库 strike）
    pub async fn upsert_checked_nodes_no_strike(&self, nodes: &[CheckedNode]) -> CoreResult<usize> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let now = Utc::now().to_rfc3339();
        for item in nodes {
            let fp_hex = hex::encode(item.node.fingerprint);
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
                    exit_ip, country_code, asn, ip_type, unlock_bits, ip_risk,
                    score, ema_score, success_runs, fail_count, first_seen_at, last_checked_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?17, 1, 0, ?18, ?18)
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
                    ip_risk = excluded.ip_risk,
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
            .bind(item.result.ip_risk.map(|v| v as i64))
            .bind(item.result.score as f64)
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(nodes.len())
    }

    /// G1: 加载军火库节点——宽容保留（grace_days 内验证通过）+ 稳定门槛 + strike 上限，
    /// 专项国置顶排序（focus 国最前，其余按稳定轮数 / EMA / 延迟择优），对齐军火库会话 merged 库口径
    pub async fn load_library_nodes(
        &self,
        grace_days: u32,
        min_success_runs: i64,
        max_fail_count: i64,
        focus_countries: &[String],
        limit: usize,
    ) -> CoreResult<Vec<CheckedNode>> {
        // 国别码仅允许字母（防注入），进 CASE 排序键
        let focus: Vec<String> = focus_countries
            .iter()
            .map(|c| c.trim().to_uppercase())
            .filter(|c| c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()))
            .collect();
        let focus_clause = if focus.is_empty() {
            String::new()
        } else {
            let list = focus
                .iter()
                .map(|c| format!("'{c}'"))
                .collect::<Vec<_>>()
                .join(",");
            format!("CASE WHEN UPPER(country_code) IN ({list}) THEN 0 ELSE 1 END, ")
        };

        let sql = format!(
            r#"
            SELECT node_json, tcp_latency_ms, http_latency_ms, download_mbps,
                   exit_ip, country_code, asn, ip_type, unlock_bits, ip_risk, ema_score, last_checked_at, success_runs
            FROM nodes
            WHERE last_checked_at >= ?
              AND success_runs >= ?
              AND fail_count < ?
            ORDER BY {focus_clause}success_runs DESC, ema_score DESC, http_latency_ms ASC
            LIMIT ?
            "#
        );

        let grace_cutoff = (Utc::now() - chrono::Duration::days(grace_days as i64)).to_rfc3339();
        let rows = sqlx::query(&sql)
            .bind(&grace_cutoff)
            .bind(min_success_runs)
            .bind(max_fail_count)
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
                ip_risk: row.get::<Option<i64>, _>("ip_risk").map(|v| v as u8),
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

    /// G1: 军火库渲染前 TCP 剔死（对齐军火库会话"合并时自动剔死节点"）——
    /// 对给定节点做 TCP 握手（50 并发），失败者 fail_count 直接打到 max_fail_count，下轮渲染即逐出
    pub async fn evict_dead_nodes(
        &self,
        nodes: &[CheckedNode],
        max_fail_count: i64,
    ) -> CoreResult<usize> {
        use futures::StreamExt;
        use tokio::net::TcpStream;

        // UDP/QUIC 协议不做 TCP 剔死，跳过。
        // 注：闭包只吃 owned 值——引用参数闭包会触发 rustc #102211 HRTB Send 误报
        let mut tcp_candidates: Vec<CheckedNode> = Vec::new();
        for item in nodes {
            if matches!(
                item.node.protocol,
                pf_core::Protocol::Hysteria2 { .. } | pf_core::Protocol::Tuic { .. }
            ) {
                continue;
            }
            tcp_candidates.push(item.clone());
        }

        let futs: Vec<_> = tcp_candidates
            .into_iter()
            .map(|node| async move {
                let addr = (node.node.server.as_str(), node.node.port);
                let ok = tokio::time::timeout(
                    std::time::Duration::from_millis(2500),
                    TcpStream::connect(addr),
                )
                .await
                .is_ok_and(|r| r.is_ok());
                if ok { None } else { Some(hex::encode(node.node.fingerprint)) }
            })
            .collect();

        let dead_fps: Vec<String> = futures::stream::iter(futs)
            .buffer_unordered(50)
            .filter_map(|x| async move { x })
            .collect()
            .await;

        if dead_fps.is_empty() {
            return Ok(0);
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        for chunk in dead_fps.chunks(400) {
            let placeholders = vec!["?"; chunk.len()].join(",");
            let sql = format!(
                "UPDATE nodes SET fail_count = ? WHERE fingerprint IN ({placeholders})"
            );
            let mut q = sqlx::query(&sql).bind(max_fail_count);
            for fp in chunk {
                q = q.bind(fp);
            }
            q.execute(&mut *tx)
                .await
                .map_err(|e| CoreError::Storage(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(dead_fps.len())
    }

    /// G3: 三检全过节点加一轮稳定分（success_runs +1），账本向稳定核倾斜
    pub async fn bump_success_runs(&self, fingerprints: &[pf_core::NodeFingerprint]) -> CoreResult<usize> {
        if fingerprints.is_empty() {
            return Ok(0);
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut n = 0usize;
        for chunk in fingerprints.chunks(400) {
            let placeholders = vec!["?"; chunk.len()].join(",");
            let sql = format!(
                "UPDATE nodes SET success_runs = success_runs + 1 WHERE fingerprint IN ({placeholders})"
            );
            let mut q = sqlx::query(&sql);
            for fp in chunk {
                q = q.bind(hex::encode(fp));
            }
            let r = q
                .execute(&mut *tx)
                .await
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            n += r.rows_affected() as usize;
        }
        tx.commit()
            .await
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(n)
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

/// 行记录 → CheckedNode（load_top_nodes / load_library_nodes 同构口径，供 v0.7.0 保留合并复用）
fn row_to_checked_node(row: &sqlx::sqlite::SqliteRow) -> Option<CheckedNode> {
    let node_json: String = row.get("node_json");
    let node = serde_json::from_str::<NodeIR>(&node_json).ok()?;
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

    Some(CheckedNode {
        node: Arc::new(node),
        result: CheckResult {
            tcp_latency_ms: row.get::<Option<i64>, _>("tcp_latency_ms").map(|v| v as u32),
            http_latency_ms: row.get::<Option<i64>, _>("http_latency_ms").map(|v| v as u32),
            download_mbps: row.get::<Option<f64>, _>("download_mbps").map(|v| v as f32),
            exit_ip: row.get("exit_ip"),
            country_code: row.get("country_code"),
            asn: row.get::<Option<i64>, _>("asn").map(|v| v as u32),
            ip_type,
            unlocks: UnlockFlags::from_bits_truncate(unlock_bits as u64),
            ip_risk: row.get::<Option<i64>, _>("ip_risk").map(|v| v as u8),
            score: row.get::<f64, _>("ema_score") as f32,
            checked_at,
            success_runs: row.get::<Option<i64>, _>("success_runs"),
        },
        display_name: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_core::{NodeIR, Protocol};

    /// 构造一个可直接入库的 CheckedNode
    fn fake_node(name: &str, server: &str, country: &str) -> CheckedNode {
        let node = NodeIR {
            name: name.to_string(),
            source: "test".to_string(),
            server: server.to_string(),
            port: 443,
            fingerprint: blake3::hash(server.as_bytes()).into(),
            protocol: Protocol::Shadowsocks {
                method: "aes-256-gcm".into(),
                password: "x".into(),
                plugin: None,
                plugin_opts: None,
            },
            tls: None,
            transport: None,
        };
        let mut cn = CheckedNode::new(Arc::new(node));
        cn.result.country_code = Some(country.to_string());
        cn.result.score = 60.0;
        cn
    }

    #[tokio::test]
    async fn load_recent_verified_respects_exclude_and_window() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = format!("sqlite://{}/test.db?mode=rwc", dir.path().display());
        let store = NodeStore::connect(&db_path).await.unwrap();

        let a = fake_node("a", "1.1.1.1", "SG");
        let b = fake_node("b", "2.2.2.2", "US");
        let c = fake_node("c", "3.3.3.3", "HK");
        store.upsert_checked_nodes(&[a, b.clone(), c]).await.unwrap();

        // 排除 b 后应只剩 a/c（近 3 天窗口内全部命中）
        let exclude = vec![b.node.fingerprint];
        let got = store.load_recent_verified(3, 100, &exclude).await.unwrap();
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|n| n.node.fingerprint != b.node.fingerprint));

        // 0 天窗口：cutoff=now，历史 last_checked_at 早于窗口 → 空
        let none = store.load_recent_verified(0, 100, &[]).await.unwrap();
        assert!(none.is_empty());
    }
}
