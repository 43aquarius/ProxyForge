use chrono::{DateTime, Utc};
use cron::Schedule;
use pf_checker::{CheckPipeline, PipelineProgress, SingBoxBatchEngine};
use pf_collector::{
    ensure_geoip_databases, AutoPoolCollector, GithubSearchCollector, HttpSubCollector,
    TelegramCollector, WebFuzzCollector,
};
use pf_converter::{Base64Converter, ClashConverter, SingBoxConverter};
use pf_core::config::{CollectorConfig, OutputProfile};
use pf_core::{
    AppConfig, CheckedNode, Collector, Converter, CoreError, CoreResult, Parser, RawPayload,
};
use pf_parser::{Deduplicator, UnifiedParser};
use pf_publisher::build_publishers;
use pf_storage::NodeStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};
use tracing::{error, info, warn};

/// 单次全链路运行报告（含 N1 分协议统计 + N6 保底标记 + N8 分阶段耗时与失败源数）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub elapsed_secs: f64,
    pub collect_secs: f64,
    pub check_secs: f64,
    pub publish_secs: f64,
    pub collected_raw_nodes: usize,
    pub unique_nodes: usize,
    pub failed_sources: usize,
    pub tcp_passed: usize,
    pub alive_nodes: usize,
    pub speed_passed: usize,
    pub final_verify_before: usize,
    pub final_verify_after: usize,
    pub final_verify_rate: f64,
    /// R3: 终验首道失败后延迟复测救回的节点数
    pub retry_rescued: usize,
    /// R1: 是否实际执行了 mihomo 双内核终验（二进制缺失时为 false 并优雅降级）
    pub dual_kernel_used: bool,
    /// R1: mihomo 复验后幸存节点数（未执行时为 None）
    pub dual_kernel_after: Option<usize>,
    pub speed_fallback_used: bool,
    pub by_protocol: BTreeMap<String, usize>,
    pub published_files: Vec<String>,
}

pub struct Engine {
    config: AppConfig,
    store: Option<NodeStore>,
    progress_tx: broadcast::Sender<PipelineProgress>,
}

impl Engine {
    pub fn new(config: AppConfig, store: Option<NodeStore>) -> Self {
        let (progress_tx, _) = broadcast::channel(256);
        Self {
            config,
            store,
            progress_tx,
        }
    }

    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    pub fn store(&self) -> Option<&NodeStore> {
        self.store.as_ref()
    }

    pub fn subscribe_progress(&self) -> broadcast::Receiver<PipelineProgress> {
        self.progress_tx.subscribe()
    }

    pub async fn run_once(&self) -> CoreResult<(RunReport, Vec<CheckedNode>)> {
        let started_at = Utc::now();
        info!("ProxyForge run started");

        // P1-5 / N10: 启动检测 GeoLite2 mmdb（缺失或超过 7 天自动更新）
        ensure_geoip_databases(
            self.config.checker.geoip_db_path.as_deref(),
            self.config.checker.asn_db_path.as_deref(),
            self.config.proxy_url.as_deref(),
        )
        .await;

        let t_collect_start = Utc::now();

        // 1. 多源并发采集
        let collectors = build_collectors(
            &self.config.collectors,
            self.config.proxy_url.as_deref(),
        );
        let (tx, mut rx) = mpsc::channel::<RawPayload>(256);
        let failed_sources = Arc::new(AtomicUsize::new(0));

        let mut join_handles = Vec::with_capacity(collectors.len());
        for collector in collectors {
            let tx_clone = tx.clone();
            let fail_cnt = Arc::clone(&failed_sources);
            join_handles.push(tokio::spawn(async move {
                match collector.fetch(tx_clone).await {
                    Ok(n) => info!(collector = collector.name(), count = n, "collector finished"),
                    Err(e) => {
                        fail_cnt.fetch_add(1, Ordering::Relaxed);
                        warn!(collector = collector.name(), error = %e, "collector failed");
                    }
                }
            }));
        }
        drop(tx);

        // 2. 流式解析与 blake3 指纹去重
        let parser = UnifiedParser;
        let dedup = Deduplicator::new();
        let mut collected_raw_nodes = 0usize;
        let mut unique_nodes = Vec::new();

        // N7: 仅注入未入冷宫（fail_count < 3）且历史表现稳定的老节点
        if let Some(store) = &self.store {
            if let Ok(prev_nodes) = store.load_top_nodes(500).await {
                let mut reused = 0usize;
                for item in prev_nodes {
                    if dedup.insert(item.node.fingerprint) {
                        unique_nodes.push((*item.node).clone());
                        reused += 1;
                    }
                }
                if reused > 0 {
                    info!(reused, "injected healthy historical nodes from SQLite strike ledger");
                }
            }
        }

        while let Some(payload) = rx.recv().await {
            let parsed = parser.parse(&payload);
            collected_raw_nodes += parsed.len();
            for node in parsed {
                if dedup.insert(node.fingerprint) {
                    unique_nodes.push(node);
                }
            }
        }
        for h in join_handles {
            let _ = h.await;
        }

        let t_collect_end = Utc::now();
        let collect_secs = round2((t_collect_end - t_collect_start).num_milliseconds() as f64 / 1000.0);

        let unique_count = unique_nodes.len();
        info!(
            raw = collected_raw_nodes,
            unique = unique_count,
            collect_secs,
            "collection and deduplication complete"
        );

        // 3. 严格真实口径检测流水线（含 N1 Final Re-Verify 与 N6 min_publish 保底）
        let t_check_start = Utc::now();
        let pipeline = CheckPipeline::new(
            self.config.checker.clone(),
            Some(self.progress_tx.clone()),
        );
        let (mut checked_nodes, stats) = pipeline.run_with_stats(unique_nodes).await?;
        let t_check_end = Utc::now();
        let check_secs = round2((t_check_end - t_check_start).num_milliseconds() as f64 / 1000.0);

        // 4. 发布前 sing-box check 整配置校验 + 持久化 + 多端发布
        let t_pub_start = Utc::now();
        if !checked_nodes.is_empty() {
            checked_nodes = self.verify_and_clean_before_publish(checked_nodes).await;
        }
        let final_count = checked_nodes.len();

        if let Some(store) = &self.store {
            if let Err(e) = store.upsert_checked_nodes(&checked_nodes).await {
                warn!(error = %e, "failed to persist checked nodes to SQLite");
            }
        }

        // R2: 从账本回填历史通过轮数，供稳定核分层分组与命名模板 {{ runs }} 使用
        if let Some(store) = &self.store {
            let fps: Vec<pf_core::NodeFingerprint> =
                checked_nodes.iter().map(|n| n.node.fingerprint).collect();
            match store.success_runs_map(&fps).await {
                Ok(map) => {
                    for n in &mut checked_nodes {
                        let key = hex::encode(n.node.fingerprint);
                        if let Some(runs) = map.get(&key) {
                            n.result.success_runs = Some(*runs);
                        }
                    }
                }
                Err(e) => warn!(error = %e, "failed to load success_runs for stable-core tiers"),
            }
        }

        let publishers = build_publishers(&self.config.publishers);
        let mut published_files = Vec::new();

        for profile in &self.config.outputs {
            let converter: Box<dyn Converter> = match profile.format.as_str() {
                "clash" => Box::new(ClashConverter),
                "singbox" | "sing-box" => Box::new(SingBoxConverter),
                "base64" | "uri" => Box::new(Base64Converter),
                other => {
                    warn!(format = other, profile = %profile.name, "unsupported output format, skipping");
                    continue;
                }
            };

            match converter.convert(&checked_nodes, profile) {
                Ok(rendered) => {
                    for publisher in &publishers {
                        if let Err(e) = publisher.publish(&profile.filename, &rendered).await {
                            error!(
                                publisher = publisher.target_name(),
                                file = %profile.filename,
                                error = %e,
                                "publish failed"
                            );
                        }
                    }
                    published_files.push(profile.filename.clone());
                }
                Err(e) => {
                    error!(profile = %profile.name, error = %e, "convert failed");
                }
            }
        }

        let finished_at = Utc::now();
        let publish_secs = round2((finished_at - t_pub_start).num_milliseconds() as f64 / 1000.0);
        let elapsed_secs = round2((finished_at - started_at).num_milliseconds() as f64 / 1000.0);

        if let Some(store) = &self.store {
            let _ = store
                .record_run(started_at, finished_at, collected_raw_nodes, unique_count, final_count)
                .await;
        }

        let final_verify_rate = if stats.final_verify_before > 0 {
            round2((stats.final_verify_after as f64 / stats.final_verify_before as f64) * 100.0)
        } else {
            0.0
        };

        let report = RunReport {
            started_at,
            finished_at,
            elapsed_secs,
            collect_secs,
            check_secs,
            publish_secs,
            collected_raw_nodes,
            unique_nodes: unique_count,
            failed_sources: failed_sources.load(Ordering::Relaxed),
            tcp_passed: stats.tcp_passed,
            alive_nodes: stats.alive_passed,
            speed_passed: final_count,
            final_verify_before: stats.final_verify_before,
            final_verify_after: stats.final_verify_after,
            final_verify_rate,
            retry_rescued: stats.retry_rescued,
            dual_kernel_used: stats.dual_kernel_used,
            dual_kernel_after: stats.dual_kernel_after,
            speed_fallback_used: stats.speed_fallback_used,
            by_protocol: stats.by_protocol,
            published_files,
        };
        Ok((report, checked_nodes))
    }

    async fn verify_and_clean_before_publish(&self, mut nodes: Vec<CheckedNode>) -> Vec<CheckedNode> {
        let check_profile = OutputProfile {
            name: "pre-publish-verify".into(),
            format: "singbox".into(),
            filename: "singbox.json".into(),
            rename_template: None,
            max_nodes: None,
        };

        for _ in 0..15 {
            if nodes.is_empty() {
                break;
            }
            let Ok(json_str) = SingBoxConverter.convert(&nodes, &check_profile) else {
                break;
            };
            match SingBoxBatchEngine::verify_config_json(&self.config.checker.singbox_bin, &json_str).await {
                Ok(()) => {
                    info!(verified_nodes = nodes.len(), "pre-publish sing-box check passed");
                    return nodes;
                }
                Err((Some(out_idx), msg)) => {
                    if out_idx >= 2 && (out_idx - 2) < nodes.len() {
                        let bad = nodes.remove(out_idx - 2);
                        warn!(
                            server = %bad.node.server,
                            port = bad.node.port,
                            reason = %msg,
                            "removed invalid node caught by pre-publish sing-box check"
                        );
                        continue;
                    }
                    warn!(reason = %msg, "pre-publish sing-box check reported non-node error");
                    break;
                }
                Err((None, msg)) => {
                    warn!(reason = %msg, "pre-publish sing-box check skipped/failed");
                    break;
                }
            }
        }
        nodes
    }

    pub fn spawn_cron_scheduler(self: Arc<Self>) -> CoreResult<Option<tokio::task::JoinHandle<()>>> {
        let Some(expr) = self.config.server.cron.clone() else {
            return Ok(None);
        };
        let schedule = Schedule::from_str(&expr)
            .map_err(|e| CoreError::Config(format!("invalid cron expression '{expr}': {e}")))?;

        let handle = tokio::spawn(cron_loop(Arc::clone(&self), schedule));
        Ok(Some(handle))
    }
}

/// 独立命名 async fn 承载 Cron 循环（避免闭包 HRTB Send 推断限制）
async fn cron_loop(engine: Arc<Engine>, schedule: Schedule) {
    for next_tick in schedule.upcoming(Utc) {
        let wait_ms = (next_tick - Utc::now()).num_milliseconds().max(0) as u64;
        info!(next_run = %next_tick, "scheduled next ProxyForge run");
        tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
        if let Err(e) = engine.run_once().await {
            error!(error = %e, "scheduled run failed");
        }
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn build_collectors(configs: &[CollectorConfig], proxy_url: Option<&str>) -> Vec<Arc<dyn Collector>> {
    let mut list: Vec<Arc<dyn Collector>> = Vec::new();
    for cfg in configs {
        match cfg {
            CollectorConfig::AutoPool { name, enabled } if *enabled => {
                list.push(Arc::new(AutoPoolCollector::new(name.clone(), proxy_url)));
            }
            CollectorConfig::HttpSub { name, url, enabled } if *enabled => {
                list.push(Arc::new(HttpSubCollector::new(
                    name.clone(),
                    url.clone(),
                    proxy_url,
                )));
            }
            CollectorConfig::WebFuzz { name, url, enabled } if *enabled => {
                list.push(Arc::new(WebFuzzCollector::new(
                    name.clone(),
                    url.clone(),
                    proxy_url,
                )));
            }
            CollectorConfig::TelegramChannel {
                name,
                channel,
                max_pages,
                enabled,
            } if *enabled => {
                list.push(Arc::new(TelegramCollector::new(
                    name.clone(),
                    channel.clone(),
                    *max_pages,
                    proxy_url,
                )));
            }
            CollectorConfig::GithubSearch {
                name,
                query,
                max_repos,
                token_env,
                enabled,
            } if *enabled => {
                list.push(Arc::new(GithubSearchCollector::new(
                    name.clone(),
                    query.clone(),
                    *max_repos,
                    token_env.clone(),
                    proxy_url,
                )));
            }
            _ => {}
        }
    }
    list
}
