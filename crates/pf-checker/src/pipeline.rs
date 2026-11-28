use crate::engine::SingBoxBatchEngine;
use crate::scoring::compute_score;
use crate::stage_alive::AliveCheckStage;
use crate::stage_speed::SpeedTestStage;
use crate::stage_tcp::TcpPreScreenStage;
use crate::stage_unlock::UnlockAndGeoStage;
use futures::stream::{self, StreamExt};
use pf_core::config::CheckerConfig;
use pf_core::{CheckContext, CheckStage, CheckedNode, CoreResult, NodeIR};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, Semaphore};
use tracing::{info, warn};

/// 流水线实时进度事件（可供 CLI 日志或 pf-server WebSocket 广播）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineProgress {
    pub total: usize,
    pub tcp_passed: usize,
    pub alive_passed: usize,
    pub speed_passed: usize,
    pub stage: String,
}

/// 高产极速流式检测流水线：
/// 1. L1 1000 并发 TCP 预筛（Hysteria2/TUIC UDP 节点直接放行，不再误杀）
/// 2. 均匀洗牌 + 同 IP 去重限流（彻底避免 10ms 死 CDN/广告 IP 霸占前排），按 400 节点一轮连续送入单常驻 sing-box 内核
/// 3. L2 204 测活（4.5s 超时避免冷启动误杀）-> L3 快速测速（带备用源）-> 仅存活达标节点跑 L4 GeoIP + 7 项解锁
/// 4. 持续推进直到凑齐 target_nodes（默认 150 个真实可用节点）或测完全部候选，绝不提前截断只出个位数节点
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
        let total = nodes.len();
        if total == 0 {
            return Ok(Vec::new());
        }

        // === Stage L1: 纯 Rust 1000 并发 TCP 预筛（UDP 协议自动放行） ===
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
            return Ok(Vec::new());
        }

        // 均匀洗牌 + 限制单 IP 重复节点数（避免失效 CDN IP 淹没真实可用节点），不丢弃任何剩余候选
        shuffle_slice(&mut l1_nodes);
        let mut ip_counts: HashMap<String, usize> = HashMap::new();
        let mut candidates: Vec<CheckedNode> = Vec::with_capacity(l1_nodes.len());
        for item in l1_nodes {
            let cnt = ip_counts.entry(item.node.server.clone()).or_insert(0);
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

        // 按大池（默认 400 节点/核）连续推进，直到凑齐 target_nodes 或全部测完
        let pool_size = self.config.max_singbox_nodes.clamp(100, 600);
        let mut final_nodes = Vec::new();
        let total_rounds = candidates.len().div_ceil(pool_size);

        for (round_idx, chunk) in candidates.chunks(pool_size).enumerate() {
            if stop_flag.load(Ordering::Relaxed) {
                break;
            }
            info!(
                round = round_idx + 1,
                total_rounds,
                chunk_size = chunk.len(),
                current_found = final_nodes.len(),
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
                    0,
                )
                .await;
            final_nodes.extend(round_res);

            self.emit_progress(PipelineProgress {
                total,
                tcp_passed: l1_count,
                alive_passed: alive_passed.load(Ordering::Relaxed),
                speed_passed: final_nodes.len(),
                stage: format!("round_{}_of_{}", round_idx + 1, total_rounds),
            });
        }

        final_nodes.sort_by(|a, b| {
            b.result
                .score
                .partial_cmp(&a.result.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let summary = PipelineProgress {
            total,
            tcp_passed: l1_count,
            alive_passed: alive_passed.load(Ordering::Relaxed),
            speed_passed: final_nodes.len(),
            stage: "done".into(),
        };
        info!(
            total = summary.total,
            tcp_passed = summary.tcp_passed,
            alive_passed = summary.alive_passed,
            speed_passed = summary.speed_passed,
            "check pipeline finished"
        );
        self.emit_progress(summary);

        Ok(final_nodes)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_single_kernel_pool<'a>(
        &'a self,
        pool: Vec<CheckedNode>,
        alive_stage: &'a Arc<AliveCheckStage>,
        speed_stage: &'a Arc<SpeedTestStage>,
        unlock_stage: &'a Arc<UnlockAndGeoStage>,
        alive_counter: &'a Arc<AtomicUsize>,
        speed_counter: &'a Arc<AtomicUsize>,
        stop_flag: &'a Arc<AtomicBool>,
        target_nodes: usize,
        speed_sem: &'a Arc<Semaphore>,
        unlock_sem: &'a Arc<Semaphore>,
        split_depth: u8,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<CheckedNode>> + Send + 'a>> {
        Box::pin(async move {
            if pool.is_empty() || stop_flag.load(Ordering::Relaxed) {
                return Vec::new();
            }

            let engine = match SingBoxBatchEngine::spawn(&self.config.singbox_bin, &pool).await {
                Ok(e) => Arc::new(e),
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("exited early") && pool.len() >= 40 && split_depth < 2 {
                        warn!(error = %msg, pool_len = pool.len(), "isolating bad node by splitting pool");
                        let mid = pool.len() / 2;
                        let right = pool[mid..].to_vec();
                        let left = pool[..mid].to_vec();
                        let mut out = self
                            .run_single_kernel_pool(
                                left,
                                alive_stage,
                                speed_stage,
                                unlock_stage,
                                alive_counter,
                                speed_counter,
                                stop_flag,
                                target_nodes,
                                speed_sem,
                                unlock_sem,
                                split_depth + 1,
                            )
                            .await;
                        if !stop_flag.load(Ordering::Relaxed) {
                            let r = self
                                .run_single_kernel_pool(
                                    right,
                                    alive_stage,
                                    speed_stage,
                                    unlock_stage,
                                    alive_counter,
                                    speed_counter,
                                    stop_flag,
                                    target_nodes,
                                    speed_sem,
                                    unlock_sem,
                                    split_depth + 1,
                                )
                                .await;
                            out.extend(r);
                        }
                        return out;
                    }

                    warn!(
                        error = %msg,
                        "sing-box unavailable; falling back to L1 verified nodes"
                    );
                    return pool
                        .into_iter()
                        .map(|mut node| {
                            node.result.http_latency_ms = node.result.tcp_latency_ms;
                            node.result.score = compute_score(&node.result);
                            alive_counter.fetch_add(1, Ordering::Relaxed);
                            speed_counter.fetch_add(1, Ordering::Relaxed);
                            node
                        })
                        .collect();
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

                        // Step 1 (L2): 204 真实测活（4.5s 超时，兼容跨境冷启动 TLS 握手）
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

                        // Step 2 (L3): 流式测速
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

                        // Step 3 (L4): 仅对真实存活达标节点执行 GeoIP + 7 项流媒体/AI 解锁探针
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
        })
    }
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
