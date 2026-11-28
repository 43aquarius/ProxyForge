use chrono::{DateTime, Utc};
use cron::Schedule;
use pf_checker::{CheckPipeline, PipelineProgress};
use pf_collector::{
    AutoPoolCollector, GithubSearchCollector, HttpSubCollector, TelegramCollector, WebFuzzCollector,
};
use pf_converter::{Base64Converter, ClashConverter, SingBoxConverter};
use pf_core::config::CollectorConfig;
use pf_core::{
    AppConfig, CheckedNode, Collector, Converter, CoreError, CoreResult, Parser, RawPayload,
};
use pf_parser::{Deduplicator, UnifiedParser};
use pf_publisher::build_publishers;
use pf_storage::NodeStore;
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};
use tracing::{error, info, warn};

/// 单次全链路运行报告
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub collected_raw_nodes: usize,
    pub unique_nodes: usize,
    pub alive_nodes: usize,
    pub published_files: Vec<String>,
}

/// ProxyForge 全链路编排引擎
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

    /// 执行一次完整的“多源发现 → 解析去重 → 四级检测 → 持久化 → 转换 → 发布”闭环
    pub async fn run_once(&self) -> CoreResult<(RunReport, Vec<CheckedNode>)> {
        let started_at = Utc::now();
        info!("ProxyForge run started");

        // 1. 多源并发采集
        let collectors = build_collectors(
            &self.config.collectors,
            self.config.proxy_url.as_deref(),
        );
        let (tx, mut rx) = mpsc::channel::<RawPayload>(256);

        let mut join_handles = Vec::with_capacity(collectors.len());
        for collector in collectors {
            let tx_clone = tx.clone();
            join_handles.push(tokio::spawn(async move {
                match collector.fetch(tx_clone).await {
                    Ok(n) => info!(collector = collector.name(), count = n, "collector finished"),
                    Err(e) => warn!(collector = collector.name(), error = %e, "collector failed"),
                }
            }));
        }
        drop(tx);

        // 2. 流式解析（明文 URI / Clash YAML / Base64）与 blake3 指纹去重
        let parser = UnifiedParser;
        let dedup = Deduplicator::new();
        let mut collected_raw_nodes = 0usize;
        let mut unique_nodes = Vec::new();

        // 优先注入 SQLite 历史存活优质节点池（参考 subs-check-pro HistoryPool），让可用节点越积越多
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
                    info!(reused, "injected historical alive nodes from SQLite pool");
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

        let unique_count = unique_nodes.len();
        info!(
            raw = collected_raw_nodes,
            unique = unique_count,
            "collection and deduplication complete"
        );

        // 3. 四级有界背压检测流水线
        let pipeline = CheckPipeline::new(
            self.config.checker.clone(),
            Some(self.progress_tx.clone()),
        );
        let checked_nodes = pipeline.run(unique_nodes).await?;
        let alive_count = checked_nodes.len();

        // 4. SQLite 持久化与 EMA 历史评分更新
        if let Some(store) = &self.store {
            if let Err(e) = store.upsert_checked_nodes(&checked_nodes).await {
                warn!(error = %e, "failed to persist checked nodes to SQLite");
            }
        }

        // 5. 原生格式转换与多端发布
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
        if let Some(store) = &self.store {
            let _ = store
                .record_run(started_at, finished_at, collected_raw_nodes, unique_count, alive_count)
                .await;
        }

        let report = RunReport {
            started_at,
            finished_at,
            collected_raw_nodes,
            unique_nodes: unique_count,
            alive_nodes: alive_count,
            published_files,
        };
        Ok((report, checked_nodes))
    }

    pub fn spawn_cron_scheduler(self: Arc<Self>) -> CoreResult<Option<tokio::task::JoinHandle<()>>> {
        let Some(expr) = self.config.server.cron.clone() else {
            return Ok(None);
        };
        let schedule = Schedule::from_str(&expr)
            .map_err(|e| CoreError::Config(format!("invalid cron expression '{expr}': {e}")))?;

        let handle = tokio::spawn(async move {
            for next_tick in schedule.upcoming(Utc) {
                let wait_ms = (next_tick - Utc::now()).num_milliseconds().max(0) as u64;
                info!(next_run = %next_tick, "scheduled next ProxyForge run");
                tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
                if let Err(e) = self.run_once().await {
                    error!(error = %e, "scheduled run failed");
                }
            }
        });
        Ok(Some(handle))
    }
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
