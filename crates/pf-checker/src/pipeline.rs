use crate::engine::mihomo::MihomoBatchEngine;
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
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, Semaphore};
use tokio::time::sleep;
use tracing::{error, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineProgress {
    pub total: usize,
    pub tcp_passed: usize,
    pub alive_passed: usize,
    pub speed_passed: usize,
    pub stage: String,
}

#[derive(Debug, Clone, Default)]
pub struct PipelineStats {
    pub total: usize,
    pub tcp_passed: usize,
    pub alive_passed: usize,
    pub speed_passed: usize,
    pub final_verify_before: usize,
    pub final_verify_after: usize,
    /// R3: 终验首道失败后延迟复测救回的节点数
    pub retry_rescued: usize,
    /// R1: 是否实际执行了 mihomo 双内核终验（二进制缺失时为 false 并优雅降级）
    pub dual_kernel_used: bool,
    /// R1: mihomo 复验后幸存节点数（未执行时为 None）
    pub dual_kernel_after: Option<usize>,
    pub speed_fallback_used: bool,
    pub by_protocol: BTreeMap<String, usize>,
}

/// 终验阶段统计（R1/R3）
#[derive(Debug, Clone, Default)]
pub struct FinalVerifyStats {
    pub retry_rescued: usize,
    pub dual_kernel_used: bool,
    pub dual_kernel_after: Option<usize>,
}

/// v0.3.0 高可信度流式检测流水线：
/// - N1: 发布前对最终名单执行秒级 Final Re-Verify（淘汰测完即死节点，大幅提升独立复检真活率）+ 分协议统计
/// - N6: 支持 min_publish 保底自动降档（0.5 -> 0.1 -> 0.0 Mbps）避免空订阅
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
        mut nodes: Vec<NodeIR>,
    ) -> CoreResult<(Vec<CheckedNode>, PipelineStats)> {
        let total = nodes.len();
        if total == 0 {
            return Ok((Vec::new(), PipelineStats::default()));
        }

        // === Stage L1: 纯 Rust 分批并发 TCP 预筛（UDP/QUIC 自动放行） ===
        // v0.8.1：按 2048 节点分批 drain 消费，每批淘汰节点即时 drop，避免 4 万节点与通过集同时驻留堆内存
        let tcp_conc = self.config.tcp_concurrency.max(1);
        let tcp_timeout_ms = self.config.tcp_timeout_ms;
        let tcp_stage = Arc::new(TcpPreScreenStage);
        const L1_BATCH_SIZE: usize = 2048;

        let mut l1_nodes: Vec<CheckedNode> = Vec::new();
        while !nodes.is_empty() {
            let take = nodes.len().min(L1_BATCH_SIZE);
            let batch: Vec<NodeIR> = nodes.drain(..take).collect();
            let batch_passed: Vec<CheckedNode> = stream::iter(batch)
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
            l1_nodes.extend(batch_passed);
        }
        drop(nodes);
        pf_core::memory::reclaim_memory("after_l1_tcp");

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
                    ..Default::default()
                },
            ));
        }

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
            self.config.enable_ip_risk,
        ));
        // 测速阶段内部记录实测速率但不丢弃 L2 存活节点，由汇总层统一做门槛筛选与 N6 min_publish 保底降档
        let speed_stage = Arc::new(SpeedTestStage::new(
            self.config.speed_test_url.clone(),
            0.0,
            self.config.speed_max_bytes,
            Duration::from_millis(self.config.speed_timeout_ms),
            self.config.speed_test_urls.clone(),
        ));
        let speed_sem = Arc::new(Semaphore::new(self.config.speed_concurrency.max(1)));
        let unlock_sem = Arc::new(Semaphore::new(self.config.unlock_concurrency.max(1)));

        let pool_size = self.config.max_singbox_nodes.clamp(100, 600);
        let max_rounds = self.config.max_rounds;
        // v0.8.1：按最大计划轮数提前截断 candidates，丢弃永远不会进入内核检测的尾部节点
        if max_rounds > 0 {
            let max_candidates = max_rounds.saturating_mul(pool_size);
            if candidates.len() > max_candidates {
                candidates.truncate(max_candidates);
            }
        }
        candidates.shrink_to_fit();
        drop(ip_counts);

        let total_chunks = (candidates.len() + pool_size - 1) / pool_size;
        let planned_rounds = if max_rounds == 0 {
            total_chunks
        } else {
            total_chunks.min(max_rounds)
        };

        let mut all_l2_alive = Vec::new();
        for round_idx in 0..planned_rounds {
            if stop_flag.load(Ordering::Relaxed) || candidates.is_empty() {
                break;
            }
            let take = candidates.len().min(pool_size);
            let chunk: Vec<CheckedNode> = candidates.drain(..take).collect();
            info!(
                round = round_idx + 1,
                total_rounds = planned_rounds,
                chunk_size = chunk.len(),
                current_alive = all_l2_alive.len(),
                target_nodes,
                "launching resident sing-box kernel round"
            );

            let round_res = self
                .run_single_kernel_pool(
                    chunk,
                    &alive_stage,
                    &speed_stage,
                    &unlock_stage,
                    &alive_passed,
                    &speed_passed,
                    &stop_flag,
                    target_nodes,
                    self.config.min_speed_mbps,
                    &speed_sem,
                    &unlock_sem,
                )
                .await;
            all_l2_alive.extend(round_res);

            self.emit_progress(PipelineProgress {
                total,
                tcp_passed: l1_count,
                alive_passed: alive_passed.load(Ordering::Relaxed),
                speed_passed: speed_passed.load(Ordering::Relaxed),
                stage: format!("round_{}_of_{}", round_idx + 1, planned_rounds),
            });
        }
        drop(candidates);
        drop(unlock_stage);
        pf_core::memory::reclaim_memory("after_check_rounds");

        // P1-7: 终态端点去重
        all_l2_alive = dedup_by_endpoint_keep_best(all_l2_alive);

        // N6: 按 min_speed_mbps 筛选；若不足 min_publish 则自动降档（min_speed -> 0.1 -> 0.0）保底
        let threshold = self.config.min_speed_mbps;
        let min_pub = self.config.min_publish;
        let mut speed_fallback_used = false;
        let mut selected: Vec<CheckedNode> = all_l2_alive
            .iter()
            .filter(|n| n.result.download_mbps.unwrap_or(0.0) >= threshold)
            .cloned()
            .collect();

        if min_pub > 0 && selected.len() < min_pub && threshold > 0.0 {
            let step1: Vec<CheckedNode> = all_l2_alive
                .iter()
                .filter(|n| n.result.download_mbps.unwrap_or(0.0) >= 0.1)
                .cloned()
                .collect();
            if step1.len() >= min_pub || step1.len() > selected.len() {
                selected = step1;
                speed_fallback_used = true;
            }
            if selected.len() < min_pub && all_l2_alive.len() > selected.len() {
                selected = all_l2_alive;
                speed_fallback_used = true;
            }
            if speed_fallback_used {
                warn!(
                    min_publish = min_pub,
                    selected = selected.len(),
                    "N6 min_publish floor triggered; relaxed speed threshold to preserve subscription availability"
                );
            }
        }

        // N1+R1+R3: 发布前终验（sing-box 复验 -> 延迟复测 -> mihomo 双内核）
        let final_verify_before = selected.len();
        let (mut final_nodes, fv_stats) = if !selected.is_empty() {
            self.final_reverify(selected, &alive_stage).await
        } else {
            (Vec::new(), FinalVerifyStats::default())
        };
        let final_verify_after = final_nodes.len();
        pf_core::memory::reclaim_memory("after_final_reverify");

        final_nodes.sort_by(|a, b| {
            b.result
                .score
                .partial_cmp(&a.result.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let mut by_protocol: BTreeMap<String, usize> = BTreeMap::new();
        for n in &final_nodes {
            *by_protocol
                .entry(proto_tag(&n.node.protocol).to_string())
                .or_insert(0) += 1;
        }

        let stats = PipelineStats {
            total,
            tcp_passed: l1_count,
            alive_passed: alive_passed.load(Ordering::Relaxed),
            speed_passed: final_nodes.len(),
            final_verify_before,
            final_verify_after,
            retry_rescued: fv_stats.retry_rescued,
            dual_kernel_used: fv_stats.dual_kernel_used,
            dual_kernel_after: fv_stats.dual_kernel_after,
            speed_fallback_used,
            by_protocol,
        };
        info!(
            total = stats.total,
            tcp_passed = stats.tcp_passed,
            alive_passed = stats.alive_passed,
            final_verify_before = stats.final_verify_before,
            final_verify_after = stats.final_verify_after,
            retry_rescued = stats.retry_rescued,
            dual_kernel_used = stats.dual_kernel_used,
            dual_kernel_after = ?stats.dual_kernel_after,
            by_protocol = ?stats.by_protocol,
            "check pipeline finished (100% L2 + final re-verified)"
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

    /// N1+R1+R3: 发布前终验三段式
    /// 1) sing-box 内核复验（保留毒节点外科剔除）
    /// 2) R3: 首道失败节点延迟 final_retry_delay_ms 后复测一次，救回分钟级抖动节点
    /// 3) R1: mihomo 第二内核复验，双内核全过才发布；mihomo 缺失/启动失败时优雅降级保留 sing-box 结果
    async fn final_reverify(
        &self,
        mut pool: Vec<CheckedNode>,
        alive_stage: &Arc<AliveCheckStage>,
    ) -> (Vec<CheckedNode>, FinalVerifyStats) {
        let mut stats = FinalVerifyStats::default();
        let timeout_ms = self.config.alive_timeout_ms.min(3500);

        // --- 第 1 道：sing-box（毒节点外科剔除循环） ---
        let mut removals = 0usize;
        let engine = loop {
            if pool.is_empty() {
                return (Vec::new(), stats);
            }
            match SingBoxBatchEngine::spawn_checked(&self.config.singbox_bin, &pool).await {
                Ok(e) => break Arc::new(e),
                Err(SpawnError::BadNode { orig_idx, message }) if removals < 15 => {
                    removals += 1;
                    pool.remove(orig_idx);
                    warn!(reason = %message, "final_reverify removed invalid node");
                }
                Err(e) => {
                    warn!(error = %e, "final_reverify sing-box spawn failed; skipping final re-verify");
                    return (pool, stats);
                }
            }
        };

        let stage1: Vec<(CheckedNode, bool)> = stream::iter(pool.into_iter().enumerate())
            .map(|(idx, mut node)| {
                let eng = Arc::clone(&engine);
                let a_st = Arc::clone(alive_stage);
                async move {
                    let ok = match eng.build_client(idx, timeout_ms + 1000) {
                        Ok(client) => {
                            let ctx = CheckContext {
                                timeout_ms,
                                proxy_client: Some(client),
                            };
                            if a_st.check(&mut node, &ctx).await {
                                node.result.score = compute_score(&node.result);
                                true
                            } else {
                                false
                            }
                        }
                        Err(_) => false,
                    };
                    (node, ok)
                }
            })
            .buffer_unordered(128)
            .collect()
            .await;
        if let Ok(eng) = Arc::try_unwrap(engine) {
            eng.shutdown().await;
        }
        let (mut passed, mut failed): (Vec<CheckedNode>, Vec<CheckedNode>) = {
            let (p, f): (Vec<_>, Vec<_>) = stage1.into_iter().partition(|(_, ok)| *ok);
            (
                p.into_iter().map(|(n, _)| n).collect(),
                f.into_iter().map(|(n, _)| n).collect(),
            )
        };

        // --- 第 2 道（R3）：失败节点延迟复测 ---
        if self.config.final_reverify_retry && !failed.is_empty() {
            let delay = self.config.final_retry_delay_ms.clamp(200, 10_000);
            info!(
                count = failed.len(),
                delay_ms = delay,
                "R3: re-testing final re-verify failures after delay"
            );
            sleep(Duration::from_millis(delay)).await;
            let retry_engine = loop {
                if failed.is_empty() {
                    break None;
                }
                match SingBoxBatchEngine::spawn_checked(&self.config.singbox_bin, &failed).await {
                    Ok(e) => break Some(Arc::new(e)),
                    Err(SpawnError::BadNode { orig_idx, message }) => {
                        failed.remove(orig_idx);
                        warn!(reason = %message, "R3 retry removed invalid node");
                    }
                    Err(e) => {
                        warn!(error = %e, "R3 retry sing-box spawn failed");
                        break None;
                    }
                }
            };
            if let Some(eng) = retry_engine {
                let stage2: Vec<(CheckedNode, bool)> = stream::iter(failed.into_iter().enumerate())
                    .map(|(idx, mut node)| {
                        let eng = Arc::clone(&eng);
                        let a_st = Arc::clone(alive_stage);
                        async move {
                            let ok = match eng.build_client(idx, timeout_ms + 1000) {
                                Ok(client) => {
                                    let ctx = CheckContext {
                                        timeout_ms,
                                        proxy_client: Some(client),
                                    };
                                    if a_st.check(&mut node, &ctx).await {
                                        node.result.score = compute_score(&node.result);
                                        true
                                    } else {
                                        false
                                    }
                                }
                                Err(_) => false,
                            };
                            (node, ok)
                        }
                    })
                    .buffer_unordered(128)
                    .collect()
                    .await;
                if let Ok(eng) = Arc::try_unwrap(eng) {
                    eng.shutdown().await;
                }
                let (rescued, _): (Vec<CheckedNode>, Vec<CheckedNode>) = {
                    let (p, f): (Vec<_>, Vec<_>) = stage2.into_iter().partition(|(_, ok)| *ok);
                    (
                        p.into_iter().map(|(n, _)| n).collect(),
                        f.into_iter().map(|(n, _)| n).collect(),
                    )
                };
                stats.retry_rescued = rescued.len();
                passed.extend(rescued);
            }
        }

        // --- 第 3 道（R1）：mihomo 双内核复验 ---
        if self.config.dual_kernel_reverify && !passed.is_empty() {
            match MihomoBatchEngine::spawn_checked(&self.config.mihomo_bin, &passed).await {
                Ok(engine) => {
                    let engine = Arc::new(engine);
                    let stage3: Vec<(CheckedNode, bool)> = stream::iter(passed.into_iter().enumerate())
                        .map(|(idx, mut node)| {
                            let eng = Arc::clone(&engine);
                            let a_st = Arc::clone(alive_stage);
                            async move {
                                let ok = match eng.build_client(idx, timeout_ms + 1000) {
                                    Ok(client) => {
                                        let ctx = CheckContext {
                                            timeout_ms,
                                            proxy_client: Some(client),
                                        };
                                        if a_st.check(&mut node, &ctx).await {
                                            node.result.score = compute_score(&node.result);
                                            true
                                        } else {
                                            false
                                        }
                                    }
                                    Err(_) => false,
                                };
                                (node, ok)
                            }
                        })
                        .buffer_unordered(128)
                        .collect()
                        .await;
                    if let Ok(eng) = Arc::try_unwrap(engine) {
                        eng.shutdown().await;
                    }
                    let (survivors, dropped): (Vec<CheckedNode>, Vec<CheckedNode>) = {
                        let (p, f): (Vec<_>, Vec<_>) = stage3.into_iter().partition(|(_, ok)| *ok);
                        (
                            p.into_iter().map(|(n, _)| n).collect(),
                            f.into_iter().map(|(n, _)| n).collect(),
                        )
                    };
                    stats.dual_kernel_used = true;
                    stats.dual_kernel_after = Some(survivors.len());
                    if !dropped.is_empty() {
                        warn!(
                            before = survivors.len() + dropped.len(),
                            after = survivors.len(),
                            "R1: dual-kernel final re-verify dropped sing-box-only nodes"
                        );
                    }
                    passed = survivors;
                }
                Err(e) => {
                    warn!(
                        error = %e,
                        bin = %self.config.mihomo_bin,
                        "R1: mihomo unavailable; dual-kernel re-verify skipped (graceful degrade)"
                    );
                }
            }
        }

        (passed, stats)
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
        min_speed_mbps: f32,
        speed_sem: &Arc<Semaphore>,
        unlock_sem: &Arc<Semaphore>,
    ) -> Vec<CheckedNode> {
        if pool.is_empty() || stop_flag.load(Ordering::Relaxed) {
            return Vec::new();
        }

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
                        "too many poison nodes in round (>30); skipping round"
                    );
                    return Vec::new();
                }
                Err(SpawnError::Other(e)) => {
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

                    // L3: 流式测速
                    if enable_speed {
                        let _permit = s_sem.acquire().await.ok()?;
                        if stop.load(Ordering::Relaxed) {
                            return None;
                        }
                        let speed_ctx = CheckContext {
                            timeout_ms: speed_timeout,
                            proxy_client: Some(client.clone()),
                        };
                        let _ = s_st.check(&mut node, &speed_ctx).await;
                    }

                    let meets_speed = node.result.download_mbps.unwrap_or(0.0) >= min_speed_mbps;
                    if meets_speed {
                        let passed = s_cnt.fetch_add(1, Ordering::Relaxed) + 1;
                        if target_nodes > 0 && passed >= target_nodes {
                            stop.store(true, Ordering::Relaxed);
                        }
                    }

                    // L4: 仅对通过测速门槛的节点（或未设门槛）执行 GeoIP + 7 项解锁（解锁失败绝不影响存活）
                    if enable_unlock && (meets_speed || min_speed_mbps <= 0.0) {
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
        Protocol::Hysteria2 { .. } => "hysteria2",
        Protocol::Tuic { .. } => "tuic",
        Protocol::Socks5 { .. } => "socks5",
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
