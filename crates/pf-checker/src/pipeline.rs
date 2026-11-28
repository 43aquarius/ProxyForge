use crate::engine::singbox::{SingBoxBatchEngine, SpawnError};
use crate::scoring::compute_score;
use crate::stage_alive::AliveCheckStage;
use crate::stage_speed::SpeedTestStage;
use crate::stage_tcp::TcpPreScreenStage;
use crate::stage_unlock::UnlockAndGeoStage;
use futures::stream::{self, StreamExt};
use pf_core::config::CheckerConfig;
use pf_core::{CheckContext, CheckStage, CheckedNode, CoreResult, NodeIR, Protocol};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, Semaphore};
use tracing::{error, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineProgress {
    pub total: usize,
    pub tcp_passed: usize,
    pub alive_passed: usize,
    pub speed_passed: usize,
    pub stage: String,
}

#[derive(Debug, Clone)]
pub struct PipelineStats {
    pub total: usize,
    pub tcp_passed: usize,
    pub alive_passed: usize,
    pub speed_passed: usize,
}

/// 严格真实口径的高吞吐检测流水线（v0.2.0）：
/// - P0-3：彻底移除 L1 fallback 假存活口径——所有输出节点均 100% 通过真实 L2 204 代理测活
/// - P0-4：遇到 sing-box 报错 `outbound[N]` 时秒级精准剔除该毒节点并立即重试（不再浪费整轮）
/// - P1-7：检测完成后按 `(server, port, protocol)` 做最终去重合并，保留最高评分节点
/// - P2-12：开放 `max_rounds` 配置控制最大检测轮数
pub struct CheckPipeline {
    config: CheckerConfig,
    progress_tx: Option<broadcast::Sender<PipelineProgress>>,
}

impl CheckPipeline {
    pub fn new(
        config: CheckerConfig,
        progress_tx: Option<broadcast::Sender<PipelineProgress>>,
    ) -> Self {
        Self {
            config,
            progress_tx,
        }
    }

    fn emit_progress(&self, p: PipelineProgress) {
        if let Some(tx) = &self.progress_tx {
            let _ = tx.send(p);
        }
    }

    pub async fn run(&self, nodes: Vec<NodeIR>) -> CoreResult<Vec<CheckedNode>> {
        let (res, _) = self.run_with_stats(nodes).await?;
        Ok(res)
    }

    pub async fn run_with_stats(
        &self,
        nodes: Vec<NodeIR>,
    ) -> CoreResult<(Vec<CheckedNode>, PipelineStats)> {
        let total = nodes.len();
        if total == 0 {
            return Ok((
                Vec::new(),
                PipelineStats {
                    total: 0,
                    tcp_passed: 0,
                    alive_passed: 0,
                    speed_passed: 0,
                },
            ));
        }

        // === Stage L1: 纯 Rust 1000 并发 TCP 预筛（UDP/QUIC 自动放行） ===
        let tcp_conc = self.config.tcp_concurrency.max(1);
        let tcp_timeout_ms = self.config.tcp_timeout_ms;
        let tcp_stage = Arc::new(TcpPreScreenStage);

        let mut l1_nodes: Vec<CheckedNode> = stream::iter(nodes)
            .map(|node| {
                let st = Arc::clone(&tcp_stage);
                async move {
                    let mut checked = CheckedNode::new(Arc::new(node));
                    let ctx = CheckContext {
                        timeout_ms: tcp_timeout_ms,
                        proxy_client: None,
                    };
                    if st.check(&mut checked, &ctx).await {
                        Some(checked)
                    } else {
                        None
                    }
                }
            })
            .buffer_unordered(tcp_conc)
            .filter_map(|x| async move { x })
            .collect()
            .await;

        let l1_count = l1_nodes.len();
        info!(total, tcp_passed = l1_count, "L1 pre-screen finished (including UDP/QUIC)");
        self.emit_progress(PipelineProgress {
            total,
            tcp_passed: l1_count,
            alive_passed: 0,
            speed_passed: 0,
            stage: "L1_done".into(),
        });

        if l1_nodes.is_empty() {
            return Ok((
                Vec::new(),
                PipelineStats {
                    total,
                    tcp_passed: 0,
                    alive_passed: 0,
                    speed_passed: 0,
                },
            ));
        }

        // 均匀洗牌 + 同 IP 限额
        shuffle_slice(&mut l1_nodes);
        let mut ip_counts: HashMap<String, usize> = HashMap::new();
        let mut candidates: Vec<CheckedNode> = Vec::with_capacity(l1_nodes.len());
        for item in l1_nodes {
            let cnt = ip_counts.entry(item.node.server.to_lowercase()).or_insert(0);
            if *cnt >= 12 {
                continue;
            }
            *cnt += 1;
            candidates.push(item);
        }

        let alive_passed = Arc::new(AtomicUsize::new(0));
        let speed_passed = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let target_nodes = self.config.target_nodes;

        let alive_stage = Arc::new(AliveCheckStage::new(self.config.alive_test_url.clone()));
        let unlock_stage = Arc::new(UnlockAndGeoStage::new(
            self.config.geoip_db_path.as_deref(),
            self.config.asn_db_path.as_deref(),
        ));
        let speed_stage = Arc::new(SpeedTestStage::new(
            self.config.speed_test_url.clone(),
            self.config.min_speed_mbps,
            self.config.speed_max_bytes,
            Duration::from_millis(self.config.speed_timeout_ms),
        ));
        let speed_sem = Arc::new(Semaphore::new(self.config.speed_concurrency.max(1)));
        let unlock_sem = Arc::new(Semaphore::new(self.config.unlock_concurrency.max(1)));

        let pool_size = self.config.max_singbox_nodes.clamp(100, 600);
        let max_rounds = self.config.max_rounds;
        let all_chunks: Vec<&[CheckedNode]> = candidates.chunks(pool_size).collect();
        let planned_rounds = if max_rounds == 0 {
            all_chunks.len()
        } else {
            all_chunks.len().min(max_rounds)
        };

        let mut final_nodes = Vec::new();
        for (round_idx, chunk) in all_chunks.into_iter().take(planned_rounds).enumerate() {
            if stop_flag.load(Ordering::Relaxed) {
                break;
            }
            info!(
                round = round_idx + 1,
                total_rounds = planned_rounds,
                chunk_size = chunk.len(),
                current_verified = final_nodes.len(),
                target_nodes,
                "launching resident sing-box kernel round"
            );

            let round_res = self
                .run_single_kernel_pool(
                    chunk.to_vec(),
                    &alive_stage,
                    &speed_stage,
                    &unlock_stage,
                    &alive_passed,
                    &speed_passed,
                    &stop_flag,
                    target_nodes,
                    &speed_sem,
                    &unlock_sem,
                )
                .await;
            final_nodes.extend(round_res);

            self.emit_progress(PipelineProgress {
                total,
                tcp_passed: l1_count,
                alive_passed: alive_passed.load(Ordering::Relaxed),
                speed_passed: final_nodes.len(),
                stage: format!("round_{}_of_{}", round_idx + 1, planned_rounds),
            });
        }

        // P1-7: 发布前按 (server, port, protocol) 归一化合并去重，保留评分最高者
        final_nodes = dedup_by_endpoint_keep_best(final_nodes);

        final_nodes.sort_by(|a, b| {
            b.result
                .score
                .partial_cmp(&a.result.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let stats = PipelineStats {
            total,
            tcp_passed: l1_count,
            alive_passed: alive_passed.load(Ordering::Relaxed),
            speed_passed: final_nodes.len(),
        };
        info!(
            total = stats.total,
            tcp_passed = stats.tcp_passed,
            alive_passed = stats.alive_passed,
            speed_passed = stats.speed_passed,
            "check pipeline finished (100% L2-verified)"
        );
        self.emit_progress(PipelineProgress {
            total: stats.total,
            tcp_passed: stats.tcp_passed,
            alive_passed: stats.alive_passed,
            speed_passed: stats.speed_passed,
            stage: "done".into(),
        });

        Ok((final_nodes, stats))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_single_kernel_pool(
        &self,
        mut pool: Vec<CheckedNode>,
        alive_stage: &Arc<AliveCheckStage>,
        speed_stage: &Arc<SpeedTestStage>,
        unlock_stage: &Arc<UnlockAndGeoStage>,
        alive_counter: &Arc<AtomicUsize>,
        speed_counter: &Arc<AtomicUsize>,
        stop_flag: &Arc<AtomicBool>,
        target_nodes: usize,
        speed_sem: &Arc<Semaphore>,
        unlock_sem: &Arc<Semaphore>,
    ) -> Vec<CheckedNode> {
        if pool.is_empty() || stop_flag.load(Ordering::Relaxed) {
            return Vec::new();
        }

        // P0-4: 精准按 outbound[N] 剔除毒节点循环（秒级收敛，不再浅层二分或降级污染结果）
        let mut removals = 0usize;
        let engine = loop {
            if pool.is_empty() {
                return Vec::new();
            }
            match SingBoxBatchEngine::spawn_checked(&self.config.singbox_bin, &pool).await {
                Ok(e) => break Arc::new(e),
                Err(SpawnError::BadNode { orig_idx, message }) if removals < 30 => {
                    removals += 1;
                    let bad = pool.remove(orig_idx);
                    warn!(
                        server = %bad.node.server,
                        port = bad.node.port,
                        name = %bad.node.name,
                        reason = %message,
                        "surgically removed poison node from sing-box pool and retrying"
                    );
                }
                Err(SpawnError::BadNode { message, .. }) => {
                    error!(
                        error = %message,
                        "too many poison nodes in round (>30); skipping round instead of faking L1 alive"
                    );
                    return Vec::new();
                }
                Err(SpawnError::Other(e)) => {
                    // P0-3: 绝不把 L1 TCP 通过当作存活发布！直接记录错误并丢弃本轮
                    error!(
                        error = %e,
                        "sing-box failed to start; skipping round (zero fake-alive fallback)"
                    );
                    return Vec::new();
                }
            }
        };

        let alive_timeout = self.config.alive_timeout_ms;
        let speed_timeout = self.config.speed_timeout_ms;
        let alive_conc = self.config.alive_concurrency.max(1);
        let enable_unlock = self.config.enable_unlock;
        let enable_speed = self.config.enable_speed;

        let results: Vec<CheckedNode> = stream::iter(pool.into_iter().enumerate())
            .map(|(idx, mut node)| {
                let eng = Arc::clone(&engine);
                let a_st = Arc::clone(alive_stage);
                let s_st = Arc::clone(speed_stage);
                let u_st = Arc::clone(unlock_stage);
                let a_cnt = Arc::clone(alive_counter);
                let s_cnt = Arc::clone(speed_counter);
                let stop = Arc::clone(stop_flag);
                let s_sem = Arc::clone(speed_sem);
                let u_sem = Arc::clone(unlock_sem);
                async move {
                    if stop.load(Ordering::Relaxed) {
                        return None;
                    }
                    let client = eng
                        .build_client(idx, speed_timeout.max(alive_timeout) + 2000)
                        .ok()?;

                    // L2: 双源 204 真实代理测活
                    let alive_ctx = CheckContext {
                        timeout_ms: alive_timeout,
                        proxy_client: Some(client.clone()),
                    };
                    if !a_st.check(&mut node, &alive_ctx).await {
                        return None;
                    }
                    a_cnt.fetch_add(1, Ordering::Relaxed);

                    if stop.load(Ordering::Relaxed) {
                        return None;
                    }

                    // L3: 流式测速过滤（默认 >= 0.5 Mbps）
                    if enable_speed {
                        let _permit = s_sem.acquire().await.ok()?;
                        if stop.load(Ordering::Relaxed) {
                            return None;
                        }
                        let speed_ctx = CheckContext {
                            timeout_ms: speed_timeout,
                            proxy_client: Some(client.clone()),
                        };
                        if !s_st.check(&mut node, &speed_ctx).await {
                            return None;
                        }
                    }

                    let passed = s_cnt.fetch_add(1, Ordering::Relaxed) + 1;
                    if target_nodes > 0 && passed >= target_nodes {
                        stop.store(true, Ordering::Relaxed);
                    }

                    // L4: 仅对通过测活与测速的优质节点跑 GeoIP + 7 项解锁探针
                    if enable_unlock {
                        if let Ok(_u_permit) = u_sem.acquire().await {
                            let unlock_ctx = CheckContext {
                                timeout_ms: 2800,
                                proxy_client: Some(client),
                            };
                            let _ = u_st.check(&mut node, &unlock_ctx).await;
                        }
                    }

                    node.result.score = compute_score(&node.result);
                    Some(node)
                }
            })
            .buffer_unordered(alive_conc)
            .filter_map(|x| async move { x })
            .collect()
            .await;

        if let Ok(eng) = Arc::try_unwrap(engine) {
            eng.shutdown().await;
        }
        results
    }
}

fn proto_tag(p: &Protocol) -> &'static str {
    match p {
        Protocol::Shadowsocks { .. } => "ss",
        Protocol::Vmess { .. } => "vmess",
        Protocol::Vless { .. } => "vless",
        Protocol::Trojan { .. } => "trojan",
        Protocol::Hysteria2 { .. } => "hy2",
        Protocol::Tuic { .. } => "tuic",
    }
}

fn dedup_by_endpoint_keep_best(nodes: Vec<CheckedNode>) -> Vec<CheckedNode> {
    let mut best: HashMap<(String, u16, &'static str), CheckedNode> = HashMap::new();
    for item in nodes {
        let key = (
            item.node.server.trim().to_lowercase(),
            item.node.port,
            proto_tag(&item.node.protocol),
        );
        match best.get(&key) {
            Some(existing) if existing.result.score >= item.result.score => {}
            _ => {
                best.insert(key, item);
            }
        }
    }
    best.into_values().collect()
}

fn shuffle_slice<T>(slice: &mut [T]) {
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    if seed == 0 {
        seed = 0xCAFE_BABE_DEAD_BEEF;
    }
    for i in (1..slice.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let j = (seed as usize) % (i + 1);
        slice.swap(i, j);
    }
}
