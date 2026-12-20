use chrono::{DateTime, Utc};
use cron::Schedule;
use pf_checker::{
    CheckPipeline, PipelineProgress, SingBoxBatchEngine, MihomoBatchEngine, AliveCheckStage,
};
use pf_collector::{
    ensure_geoip_databases, AutoPoolCollector, GithubSearchCollector, HttpSubCollector,
    RemoteListCollector, TelegramCollector, WebFuzzCollector,
};
use pf_converter::{Base64Converter, ClashConverter, SingBoxConverter};
use pf_core::config::{CollectorConfig, FilterConfig, OutputProfile};
use pf_core::{
    AppConfig, CheckedNode, Collector, Converter, CoreError, CoreResult, NodeFingerprint,
    NodeIR, RawPayload, CheckStage,
};
use pf_parser::{Deduplicator, UnifiedParser};
use pf_publisher::build_publishers;
use pf_storage::NodeStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};
use tracing::{error, info, warn};
use futures::StreamExt;

pub mod lock;
pub use lock::RunLock;

/// 单轮 ingest（外部输入吸收）报告
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestReport {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub elapsed_secs: f64,
    pub inputs: Vec<String>,
    pub inputs_failed: usize,
    pub parsed: usize,
    pub dedup: usize,
    /// verify=false（信任上游）时为 None
    pub verified: Option<usize>,
    /// 同快照多检（三检法）各轮 mihomo 抽检通过数，不含首轮全链路
    pub spot_rounds: Vec<usize>,
    /// 最终吸收数（并集口径）
    pub admitted: usize,
    /// 首轮失败但被后续抽检救回的节点数
    pub rescued: usize,
    /// 全部轮次通过（稳定加成）节点数
    pub all_pass: usize,
    pub library_nodes: Option<usize>,
    pub published_files: Vec<String>,
}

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
    /// G1: 军火库本轮渲染节点数（未启用时 None）
    #[serde(default)]
    pub library_nodes: Option<usize>,
    /// G7: clash 产物是否通过 mihomo -t 整配置硬校验（无 clash 输出或校验失败为 None/false）
    #[serde(default)]
    pub clash_config_verified: Option<bool>,
    /// v0.7.0 国家过滤：本轮生效的仅保留国列表（空 = 未启用）
    #[serde(default)]
    pub country_filter: Vec<String>,
    /// v0.7.0 国家过滤：被过滤掉的节点数
    #[serde(default)]
    pub country_filtered_out: usize,
    /// v0.7.0 防自动删除：从 SQLite 保留合并进本轮发布集的历史节点数
    #[serde(default)]
    pub retained_nodes: usize,
}

/// v0.7.0 国家过滤器：include 非空时仅保留命中国家（未知国 UN 视为不命中）；exclude 优先。
#[derive(Debug, Clone, Default)]
pub struct CountryFilter {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl CountryFilter {
    /// 解析国别码列表：逗号/空格分隔，统一大写，去重，仅保留两位字母
    pub fn parse(include: &[String], exclude: &[String]) -> Self {
        Self {
            include: normalize_codes(include),
            exclude: normalize_codes(exclude),
        }
    }

    pub fn from_config(cfg: &FilterConfig) -> Self {
        Self::parse(&cfg.include_countries, &cfg.exclude_countries)
    }

    pub fn is_active(&self) -> bool {
        !self.include.is_empty() || !self.exclude.is_empty()
    }

    /// 单节点匹配（大小写不敏感；未知国 None/UN 在 include 非空时判不命中）
    pub fn matches(&self, country_code: Option<&str>) -> bool {
        let cc = country_code
            .map(|c| c.trim().to_uppercase())
            .filter(|c| c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()))
            .unwrap_or_else(|| "UN".to_string());
        if self.exclude.iter().any(|e| *e == cc) {
            return false;
        }
        if self.include.is_empty() {
            return true;
        }
        self.include.iter().any(|i| *i == cc)
    }

    /// 拆分 (保留节点, 被过滤节点)
    pub fn split(self, nodes: Vec<CheckedNode>) -> (Vec<CheckedNode>, Vec<CheckedNode>) {
        let mut keep = Vec::new();
        let mut drop = Vec::new();
        for n in nodes {
            if self.matches(n.result.country_code.as_deref()) {
                keep.push(n);
            } else {
                drop.push(n);
            }
        }
        (keep, drop)
    }
}

fn normalize_codes(raw: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in raw {
        for part in item.split(&[',', ' ', ';']) {
            let code = part.trim().to_uppercase();
            if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) && !out.contains(&code) {
                out.push(code);
            }
        }
    }
    out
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
        self.run_once_inner(None).await
    }

    /// v0.7.0：带运行期国家过滤覆盖的全链路（None = 用 config.filter；
    /// Some(空) 显式关闭过滤，优先级：运行参数 > 配置文件）
    pub async fn run_once_with_filter(
        &self,
        run_filter: Option<CountryFilter>,
    ) -> CoreResult<(RunReport, Vec<CheckedNode>)> {
        self.run_once_inner(run_filter.as_ref()).await
    }

    async fn run_once_inner(
        &self,
        run_filter: Option<&CountryFilter>,
    ) -> CoreResult<(RunReport, Vec<CheckedNode>)> {
        // v0.7.0：本轮生效的国家过滤（运行参数覆盖配置文件）
        let effective_filter = run_filter
            .cloned()
            .unwrap_or_else(|| CountryFilter::from_config(&self.config.filter));

        let started_at = Utc::now();
        // G5: 防并发锁（未配置时零开销；被占用时返回 Busy，CLI 约定退出码 4）
        let _lock_guard = RunLock::acquire(
            self.config.engine.lock_file.as_deref(),
            self.config.engine.lock_stale_secs,
        )?;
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
        // v0.8.1：收紧背压通道容量（256 -> 8），限制在途原始订阅体数量以压低峰值堆占用
        let (tx, mut rx) = mpsc::channel::<RawPayload>(8);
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
            collected_raw_nodes += parser.parse_into_dedup(&payload, &dedup, &mut unique_nodes);
            drop(payload);
        }
        for h in join_handles {
            let _ = h.await;
        }
        // v0.8.1：采集完成后立即释放去重集合与多余容量，并在进入检测前向 OS 归还峰值堆页
        drop(dedup);
        unique_nodes.shrink_to_fit();
        pf_core::memory::reclaim_memory("after_collect");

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

        // v0.7.0 国家过滤：GeoIP 定国后硬筛，只保留命中国家的节点
        let mut country_filtered_out = 0usize;
        if effective_filter.is_active() {
            let before = checked_nodes.len();
            let (kept, dropped) = effective_filter.clone().split(checked_nodes);
            checked_nodes = kept;
            country_filtered_out = dropped.len();
            info!(
                include = ?effective_filter.include,
                exclude = ?effective_filter.exclude,
                kept = before - dropped.len(),
                dropped = dropped.len(),
                "country filter applied"
            );
        }

        // 4. 发布前 sing-box check 整配置校验 + 持久化 + 多端发布
        let t_pub_start = Utc::now();
        if !checked_nodes.is_empty() {
            checked_nodes = self.verify_and_clean_before_publish(checked_nodes).await;
        }

        // v0.7.0 防自动删除：近 N 天验证通过的历史节点直接并入发布集（不再随单轮波动消失）
        let mut retained_nodes = 0usize;
        if let Some(store) = &self.store {
            let eng = &self.config.engine;
            if eng.retain_days > 0 {
                let exclude: Vec<NodeFingerprint> =
                    checked_nodes.iter().map(|n| n.node.fingerprint).collect();
                match store
                    .load_recent_verified(eng.retain_days, eng.retain_max_nodes, &exclude)
                    .await
                {
                    Ok(extra) if !extra.is_empty() => {
                        // 历史节点同样受国家过滤约束
                        let extra = if effective_filter.is_active() {
                            effective_filter.clone().split(extra).0
                        } else {
                            extra
                        };
                        retained_nodes = extra.len();
                        info!(
                            retained = retained_nodes,
                            within_days = eng.retain_days,
                            "merged recently-verified historical nodes into publish set"
                        );
                        checked_nodes.extend(extra);
                    }
                    Ok(_) => {}
                    Err(e) => warn!(error = %e, "retention merge query failed"),
                }
            }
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

        let (published_files, clash_config_verified) = self
            .publish_profiles(checked_nodes.clone(), self.config.outputs.clone())
            .await;

        // G1: 军火库自动吸收渲染（跨次合并库，宽容保留 + 稳定核分层 + 专项国置顶）。
        // 注：放独立 tokio 任务跑（影子引擎全字段克隆、所有权转移）：spawn 边界使 Send
        // 在具体生命周期上证明，规避 rustc #102211 嵌套 &self async fn 的 HRTB Send 误报
        let library_nodes = if self.config.library.enabled && self.config.library.absorb_runs {
            let shadow = Engine {
                config: self.config.clone(),
                store: self.store.clone(),
                progress_tx: self.progress_tx.clone(),
            };
            match tokio::spawn(async move { shadow.render_library(false).await }).await {
                Ok(Ok(n)) => Some(n),
                Ok(Err(e)) => {
                    warn!(error = %e, "library render failed after run");
                    None
                }
                Err(e) => {
                    warn!(error = %e, "library render task panicked");
                    None
                }
            }
        } else {
            None
        };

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
            library_nodes,
            clash_config_verified,
            country_filter: effective_filter.include.clone(),
            country_filtered_out,
            retained_nodes,
        };

        // G6: 战报落盘 + 心跳追加（对齐军火库会话 last-run.json / heartbeat 语义）
        self.persist_report("run", &serde_json::to_value(&report).unwrap_or(serde_json::Value::Null), library_nodes);
        pf_core::memory::reclaim_memory("after_run");

        Ok((report, checked_nodes))
    }

    async fn verify_and_clean_before_publish(&self, mut nodes: Vec<CheckedNode>) -> Vec<CheckedNode> {
        let check_profile = OutputProfile {
            name: "pre-publish-verify".into(),
            format: "singbox".into(),
            filename: "singbox.json".into(),
            rename_template: None,
            max_nodes: None,
            focus_countries: None,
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

    /// G7: 渲染并发布一组输出档。clash 格式额外做 mihomo -t 整配置硬校验
    /// （按 mihomo 报错中的 proxy 序号外科剔除后重渲染；无法定位问题节点则放弃发布该档案）。
    /// 返回 (已发布文件名, clash 校验结论)
    /// 注：发布器在函数内构建（避免 async fn 参数含 trait 对象引用触发 rustc HRTB Send 误报）
    async fn publish_profiles(
        &self,
        nodes: Vec<CheckedNode>,
        profiles: Vec<OutputProfile>,
    ) -> (Vec<String>, Option<bool>) {
        let publishers: Vec<std::sync::Arc<dyn pf_core::Publisher>> =
            build_publishers(&self.config.publishers);
        let mut published_files = Vec::new();
        let mut clash_verified: Option<bool> = None;

        for profile in profiles {
            match profile.format.as_str() {
                "clash" => {
                    match self.verify_clash_with_mihomo(&nodes, &profile).await {
                        Ok(Some((rendered, _n))) => {
                            clash_verified = Some(true);
                            for publisher in &publishers {
                                if let Err(e) =
                                    publisher.publish(&profile.filename, &rendered).await
                                {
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
                        Ok(None) => {
                            // mihomo -t 未通过且无法自愈——拒绝发布该档案（订阅永远合法铁律）
                            clash_verified = Some(false);
                            error!(
                                profile = %profile.name,
                                "clash output rejected by mihomo -t; not published"
                            );
                        }
                        Err(e) => {
                            clash_verified = Some(false);
                            error!(profile = %profile.name, error = %e, "clash render failed");
                        }
                    }
                }
                "singbox" | "sing-box" => {
                    let converter = SingBoxConverter;
                    match converter.convert(&nodes, &profile) {
                        Ok(rendered) => {
                            for publisher in &publishers {
                                if let Err(e) =
                                    publisher.publish(&profile.filename, &rendered).await
                                {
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
                        Err(e) => error!(profile = %profile.name, error = %e, "convert failed"),
                    }
                }
                "base64" | "uri" => {
                    let converter = Base64Converter;
                    match converter.convert(&nodes, &profile) {
                        Ok(rendered) => {
                            for publisher in &publishers {
                                if let Err(e) =
                                    publisher.publish(&profile.filename, &rendered).await
                                {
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
                        Err(e) => error!(profile = %profile.name, error = %e, "convert failed"),
                    }
                }
                other => {
                    warn!(format = other, profile = %profile.name, "unsupported output format, skipping");
                }
            }
        }
        (published_files, clash_verified)
    }

    /// G7: 渲染 clash 产物并跑 `mihomo -t` 整配置硬校验。
    /// 失败时按报错中的 proxies 序号外科剔除节点后重渲染（最多 5 轮自愈）；
    /// 无法定位问题节点时返回 Ok(None) 表示"拒绝发布"。
    async fn verify_clash_with_mihomo(
        &self,
        nodes: &[CheckedNode],
        profile: &OutputProfile,
    ) -> CoreResult<Option<(String, usize)>> {
        let converter = ClashConverter;
        let mut candidates: Vec<CheckedNode> = nodes.to_vec();

        // 预排序对齐转换器内部 focus 排序（同 key + 稳定等价 = 分区不重排），
        // 保证 mihomo 报错的 proxies 序号与 candidates 下标一致，外科剔除不会错杀。
        // 注：用分区循环而非 sort_by_key——引用参数闭包会触发 rustc #102211 HRTB 误报
        if let Some(focus_list) = profile.focus_countries.as_ref().filter(|f| !f.is_empty()) {
            let focus: HashSet<String> = focus_list
                .iter()
                .map(|c| c.trim().to_uppercase())
                .filter(|c| !c.is_empty())
                .collect();
            let mut focus_group: Vec<CheckedNode> = Vec::new();
            let mut other_group: Vec<CheckedNode> = Vec::new();
            for n in candidates {
                let cc = n
                    .result
                    .country_code
                    .as_deref()
                    .unwrap_or("UN")
                    .to_uppercase();
                if focus.contains(cc.as_str()) {
                    focus_group.push(n);
                } else {
                    other_group.push(n);
                }
            }
            focus_group.extend(other_group);
            candidates = focus_group;
        }

        for _round in 0..5 {
            if candidates.is_empty() {
                return Ok(None);
            }
            let rendered = converter.convert(&candidates, profile)?;

            // mihomo 缺失时优雅降级：跳过 -t 直接放行（与 R1 双内核降级策略一致）
            if !std::path::Path::new(&self.config.checker.mihomo_bin).exists() {
                warn!(
                    bin = %self.config.checker.mihomo_bin,
                    "mihomo binary missing; skipping clash -t hard verify (graceful degrade)"
                );
                return Ok(Some((rendered, candidates.len())));
            }

            let workdir = tempfile::TempDir::new()?;
            let cfg_path = workdir.path().join("clash-verify.yaml");
            tokio::fs::write(&cfg_path, &rendered).await?;

            let output = tokio::process::Command::new(&self.config.checker.mihomo_bin)
                .arg("-t")
                .arg("-d")
                .arg(workdir.path())
                .arg("-f")
                .arg(&cfg_path)
                .output()
                .await
                .map_err(|e| {
                    CoreError::Checker(format!("failed to spawn mihomo -t: {e}"))
                })?;

            if output.status.success() {
                return Ok(Some((rendered, candidates.len())));
            }

            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let combined = format!("{stdout}{stderr}");

            if let Some(idx) = extract_mihomo_bad_proxy_index(&combined) {
                if idx < candidates.len() {
                    let bad = candidates.remove(idx);
                    warn!(
                        server = %bad.node.server,
                        port = bad.node.port,
                        reason = %combined.lines().last().unwrap_or_default(),
                        "G7: removed invalid node caught by mihomo -t, re-rendering"
                    );
                    continue;
                }
            }

            error!(
                reason = %combined.lines().last().unwrap_or_default(),
                "G7: mihomo -t failed and offending proxy could not be located; refusing to publish"
            );
            return Ok(None);
        }
        // 5 轮自愈仍未通过——拒绝发布
        error!("G7: mihomo -t still failing after 5 surgical removals; refusing to publish");
        Ok(None)
    }

    /// G1: 渲染军火库（跨次合并库）。sweep=true 时先做 TCP 剔死（对齐"合并时自动剔死节点"）。
    /// sweep 是写路径（逐出节点），与 run / ingest 共享防并发锁；纯渲染只读不加锁。
    /// 返回渲染节点数。
    pub async fn render_library(&self, sweep: bool) -> CoreResult<usize> {
        // 克隆库配置（小结构体），避免跨 await 持本地借用触发 rustc HRTB Send 误报
        let lib = self.config.library.clone();
        if !lib.enabled || lib.outputs.is_empty() {
            return Ok(0);
        }
        let _lock_guard = if sweep {
            Some(RunLock::acquire(
                self.config.engine.lock_file.as_deref(),
                self.config.engine.lock_stale_secs,
            )?)
        } else {
            None
        };
        // 克隆 store 句柄（NodeStore: Clone）而非跨 await 持引用，
        // 避免 rustc HRTB Send 误报（v0.4.0 同类坑）
        let Some(store) = self.store.clone() else {
            return Err(CoreError::Config(
                "library requires sqlite storage (do not use --no-db)".into(),
            ));
        };

        let mut nodes = store
            .load_library_nodes(
                lib.grace_days,
                lib.min_success_runs,
                lib.max_fail_count,
                &lib.focus_countries,
                lib.max_nodes,
            )
            .await?;

        if sweep {
            let evicted = store.evict_dead_nodes(&nodes, lib.max_fail_count).await?;
            if evicted > 0 {
                info!(evicted, "library sweep evicted TCP-dead nodes");
                nodes = store
                    .load_library_nodes(
                        lib.grace_days,
                        lib.min_success_runs,
                        lib.max_fail_count,
                        &lib.focus_countries,
                        lib.max_nodes,
                    )
                    .await?;
            }
        }

        // 库级专项国注入到未显式配置 focus 的输出档
        // 注：for 循环而非 map 闭包（引用参数闭包触发 rustc #102211 HRTB 误报）
        let mut profiles: Vec<OutputProfile> = Vec::with_capacity(lib.outputs.len());
        for p in &lib.outputs {
            let mut p = p.clone();
            if p.focus_countries.is_none() && !lib.focus_countries.is_empty() {
                p.focus_countries = Some(lib.focus_countries.clone());
            }
            profiles.push(p);
        }

        let node_count = nodes.len();
        let (files, _) = self.publish_profiles(nodes, profiles).await;
        info!(
            nodes = node_count,
            published = ?files,
            "library rendered (cross-run merged arsenal)"
        );
        pf_core::memory::reclaim_memory("after_library");
        Ok(node_count)
    }

    /// G2+G3: 外部输入吸收——解析任意 clash.yaml / base64 订阅 / 明文 URI 列表（本地文件或 URL），
    /// 默认走全链路验证；verify_rounds > 1 时启用三检吸收法（同快照多轮 mihomo 抽检，入并集、全过加稳定分）。
    pub async fn ingest(
        &self,
        inputs: &[String],
        source_name: &str,
        verify: bool,
        verify_rounds: u32,
        verify_interval_secs: u64,
        absorb: bool,
    ) -> CoreResult<IngestReport> {
        let started_at = Utc::now();
        // G5: 与 run 共享防并发锁
        let _lock_guard = RunLock::acquire(
            self.config.engine.lock_file.as_deref(),
            self.config.engine.lock_stale_secs,
        )?;

        // 克隆引擎/库配置（小结构体），避免跨 await 持本地借用触发 rustc HRTB Send 误报
        let lib_cfg = self.config.library.clone();
        let mut inputs_failed = 0usize;
        let mut parsed_nodes: Vec<NodeIR> = Vec::new();
        {
            let parser = UnifiedParser;
            let dedup = Deduplicator::new();
            for input in inputs {
                let content = match read_input(input).await {
                    Ok(c) => c,
                    Err(e) => {
                        inputs_failed += 1;
                        warn!(input = %input, error = %e, "ingest input unreadable, skipping");
                        continue;
                    }
                };
                let payload = RawPayload {
                    source_name: format!("{source_name}:{input}"),
                    content,
                    fetched_at: Utc::now(),
                };
                let _ = parser.parse_into_dedup(&payload, &dedup, &mut parsed_nodes);
                drop(payload);
            }
        }
        let parsed = parsed_nodes.len();

        let mut spot_rounds: Vec<usize> = Vec::new();
        let admitted: Vec<CheckedNode>;
        let mut rescued = 0usize;
        let mut all_pass_fps: Vec<NodeFingerprint> = Vec::new();
        let verified: Option<usize>;

        if verify {
            // 首轮：全链路（TCP -> L2 存活 -> 解锁/GeoIP -> 测速 -> 终验双内核），与 run 同一标准
            let pipeline = CheckPipeline::new(
                self.config.checker.clone(),
                Some(self.progress_tx.clone()),
            );
            let (survivors, _stats) = pipeline.run_with_stats(parsed_nodes.clone()).await?;
            verified = Some(survivors.len());

            if verify_rounds > 1 && !survivors.is_empty() {
                // 三检吸收法（G3）：survivors + 首轮失败者组成抽检池（上限 500 防端口耗尽），
                // 每轮间隔 verify_interval_secs 用 mihomo 逐节点 204 抽检；
                // 首轮失败但任一抽检通过 → 救回吸收（并集口径）；全轮全过 → 加稳定分
                let survivor_fps: HashSet<NodeFingerprint> =
                    survivors.iter().map(|n| n.node.fingerprint).collect();
                let mut pool: Vec<CheckedNode> = survivors.clone();
                for n in &parsed_nodes {
                    // 首轮失败者进抽检池（仅用于 mihomo 配置生成与 204 抽检）
                    let c = CheckedNode::new(Arc::new(n.clone()));
                    if !survivor_fps.contains(&c.node.fingerprint) {
                        pool.push(c);
                    }
                }
                if pool.len() > 500 {
                    warn!(
                        pool = pool.len(),
                        "spot-check pool capped at 500; truncating"
                    );
                    pool.truncate(500);
                }

                let mut pass_counts: std::collections::HashMap<NodeFingerprint, u32> =
                    std::collections::HashMap::new();
                let mut rounds_done = 0u32;
                for _round in 2..=verify_rounds {
                    if verify_interval_secs > 0 {
                        tokio::time::sleep(std::time::Duration::from_secs(
                            verify_interval_secs,
                        ))
                        .await;
                    }
                    match self.mihomo_spot_check(&pool).await {
                        Some(pass_fps) => {
                            rounds_done += 1;
                            spot_rounds.push(pass_fps.len());
                            for fp in &pass_fps {
                                *pass_counts.entry(*fp).or_insert(0) += 1;
                            }
                        }
                        None => {
                            spot_rounds.push(0);
                            warn!("spot round engine unavailable; round skipped");
                        }
                    }
                }

                // 并集吸收：survivors + 抽检救回者
                let mut union: Vec<CheckedNode> = survivors.clone();
                for node in &pool {
                    if !survivor_fps.contains(&node.node.fingerprint)
                        && pass_counts.contains_key(&node.node.fingerprint)
                    {
                        rescued += 1;
                        union.push(node.clone());
                    }
                }
                admitted = union;

                // 全过名单（首轮幸存且每一轮抽检都过）加稳定分
                if rounds_done > 0 {
                    all_pass_fps = survivors
                        .iter()
                        .filter(|n| {
                            pass_counts
                                .get(&n.node.fingerprint)
                                .map(|c| *c == rounds_done)
                                .unwrap_or(false)
                        })
                        .map(|n| n.node.fingerprint)
                        .collect();
                }
            } else {
                admitted = survivors;
            }
        } else {
            verified = None;
            // 信任上游：直接吸收（上游产物需自证已验证，如 PF 自家 dist 输出）
            admitted = parsed_nodes
                .into_iter()
                .map(|n| CheckedNode::new(Arc::new(n)))
                .collect();
        }

        let admitted_count = admitted.len();

        if absorb {
            if let Some(store) = &self.store {
                if let Err(e) = store.upsert_checked_nodes_no_strike(&admitted).await {
                    warn!(error = %e, "ingest absorb upsert failed");
                }
                if !all_pass_fps.is_empty() {
                    match store.bump_success_runs(&all_pass_fps).await {
                        Ok(n) => info!(n, "G3: all-pass nodes gained extra stability credit"),
                        Err(e) => warn!(error = %e, "bump_success_runs failed"),
                    }
                }
            }
        }

        let library_nodes = if absorb && lib_cfg.enabled {
            match self.render_library(false).await {
                Ok(n) => Some(n),
                Err(e) => {
                    warn!(error = %e, "library render failed after ingest");
                    None
                }
            }
        } else {
            None
        };

        let finished_at = Utc::now();
        let report = IngestReport {
            started_at,
            finished_at,
            elapsed_secs: round2((finished_at - started_at).num_milliseconds() as f64 / 1000.0),
            inputs: inputs.to_vec(),
            inputs_failed,
            parsed,
            dedup: parsed,
            verified,
            spot_rounds,
            admitted: admitted_count,
            rescued,
            all_pass: all_pass_fps.len(),
            library_nodes,
            published_files: Vec::new(),
        };

        // G6: 战报落盘 + 心跳
        self.persist_report(
            "ingest",
            &serde_json::to_value(&report).unwrap_or(serde_json::Value::Null),
            library_nodes,
        );
        pf_core::memory::reclaim_memory("after_ingest");

        Ok(report)
    }

    /// G3: mihomo 同快照抽检——每节点独立 socks listener，走 204 存活口径（对齐军火库三检法）
    async fn mihomo_spot_check(
        &self,
        pool: &[CheckedNode],
    ) -> Option<HashSet<NodeFingerprint>> {
        let engine =
            MihomoBatchEngine::spawn_checked(&self.config.checker.mihomo_bin, pool)
                .await
                .map_err(|e| {
                    warn!(error = %e, "mihomo spot-check engine spawn failed");
                    e
                })
                .ok()?;
        let engine = Arc::new(engine);
        let alive_stage = Arc::new(AliveCheckStage::new(
            self.config.checker.alive_test_url.clone(),
        ));
        let timeout_ms = self.config.checker.alive_timeout_ms.min(3500);

        let results: Vec<(NodeFingerprint, bool)> = futures::stream::iter(
            pool.iter().enumerate().map(|(idx, node)| {
                let eng = Arc::clone(&engine);
                let st = Arc::clone(&alive_stage);
                async move {
                    let ok = match eng.build_client(idx, timeout_ms + 1000) {
                        Ok(client) => {
                            let mut probe = node.clone();
                            let ctx = pf_core::CheckContext {
                                timeout_ms,
                                proxy_client: Some(client),
                            };
                            st.check(&mut probe, &ctx).await
                        }
                        Err(_) => false,
                    };
                    (node.node.fingerprint, ok)
                }
            }),
        )
        .buffer_unordered(64)
        .collect()
        .await;

        if let Ok(eng) = Arc::try_unwrap(engine) {
            eng.shutdown().await;
        }

        Some(
            results
                .into_iter()
                .filter(|(_, ok)| *ok)
                .map(|(fp, _)| fp)
                .collect(),
        )
    }

    /// G6: 战报落盘（report_file 原子覆写）+ 心跳追加（heartbeat_file 追加一行）。
    /// 同步 std::fs 写入（KB 级小文件）：避免 async fn 跨 await 持本地借用触发 rustc HRTB Send 误报
    fn persist_report(
        &self,
        mode: &str,
        report_json: &serde_json::Value,
        library_nodes: Option<usize>,
    ) {
        let eng = self.config.engine.clone();

        if let Some(path) = eng.report_file.as_deref() {
            let p = std::path::Path::new(path);
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
            let body = serde_json::to_string_pretty(report_json)
                .unwrap_or_else(|_| "{}".to_string());
            let tmp = p.with_extension("json.tmp");
            if let Err(e) = std::fs::write(&tmp, body.as_bytes()) {
                warn!(path = %path, error = %e, "report_file write failed");
            } else if let Err(e) = std::fs::rename(&tmp, p) {
                warn!(path = %path, error = %e, "report_file rename failed");
            }
        }

        if let Some(path) = eng.heartbeat_file.as_deref() {
            let p = std::path::Path::new(path);
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
            let published = report_json
                .get("admitted")
                .or_else(|| report_json.get("speed_passed"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let line = format!(
                "{} proxyforge {} ok published={} library={}\n",
                Utc::now().to_rfc3339(),
                mode,
                published,
                library_nodes.map(|n| n.to_string()).unwrap_or_else(|| "-".to_string())
            );
            use std::io::Write;
            match std::fs::OpenOptions::new().create(true).append(true).open(p) {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(line.as_bytes()) {
                        warn!(path = %path, error = %e, "heartbeat append failed");
                    }
                }
                Err(e) => warn!(path = %path, error = %e, "heartbeat append failed"),
            }
        }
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
        pf_core::memory::reclaim_memory("after_cron_run");
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// G2: 读取外部输入——本地文件路径直接读；http(s):// 走 HTTP 拉取
async fn read_input(input: &str) -> CoreResult<String> {
    let trimmed = input.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let client = reqwest::Client::builder()
            .user_agent("ProxyForge-ingest")
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .map_err(|e| CoreError::Checker(format!("build http client failed: {e}")))?;
        let resp = client
            .get(trimmed)
            .send()
            .await
            .map_err(|e| CoreError::Collector {
                source_name: input.to_string(),
                message: e.to_string(),
            })?;
        if !resp.status().is_success() {
            return Err(CoreError::Collector {
                source_name: input.to_string(),
                message: format!("http status {}", resp.status()),
            });
        }
        let body = resp
            .text()
            .await
            .map_err(|e| CoreError::Collector {
                source_name: input.to_string(),
                message: e.to_string(),
            })?;
        Ok(body)
    } else {
        tokio::fs::read_to_string(trimmed).await.map_err(|e| {
            CoreError::Collector {
                source_name: input.to_string(),
                message: format!("read file failed: {e}"),
            }
        })
    }
}

/// G7: 从 mihomo -t 报错中提取问题 proxies 序号。
/// mihomo 配置类报错通常形如 `proxy 3: unknow ...` / `proxies[3]` （序号对应 proxies 数组下标）。
fn extract_mihomo_bad_proxy_index(mihomo_output: &str) -> Option<usize> {
    static RE_IDX: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE_IDX
        .get_or_init(|| regex::Regex::new(r"prox(?:y|ies)\s*\[?\s*(\d+)\s*\]?").unwrap());
    re.captures(mihomo_output)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<usize>().ok())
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
            CollectorConfig::RemoteList {
                name,
                url,
                max_subs,
                enabled,
            } if *enabled => {
                list.push(Arc::new(RemoteListCollector::new(
                    name.clone(),
                    url.clone(),
                    *max_subs,
                    proxy_url,
                )));
            }
            _ => {}
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn country_filter_parse_and_match() {
        let f = CountryFilter::parse(
            &["sg, us".to_string(), "JP".to_string()],
            &["ir ru".to_string()],
        );
        assert_eq!(f.include, vec!["SG", "US", "JP"]);
        assert_eq!(f.exclude, vec!["IR", "RU"]);
        assert!(f.is_active());
        assert!(f.matches(Some("sg")));
        assert!(f.matches(Some("US")));
        assert!(!f.matches(Some("IR")));
        // include 非空时未知国不命中
        assert!(!f.matches(None));
        assert!(!f.matches(Some("UN")));
        assert!(!f.matches(Some("xx")));
    }

    #[test]
    fn country_filter_empty_means_all() {
        let f = CountryFilter::default();
        assert!(!f.is_active());
        assert!(f.matches(None));
        assert!(f.matches(Some("DE")));
    }

    #[test]
    fn country_filter_exclude_only() {
        let f = CountryFilter::parse(&[], &["cn".to_string()]);
        assert!(f.is_active());
        assert!(!f.matches(Some("CN")));
        assert!(!f.matches(Some("cn")));
        assert!(f.matches(Some("SG")));
        assert!(f.matches(None)); // 未设 include，未知国保留
    }

    #[test]
    fn country_filter_split_partitions() {
        let mk = |cc: Option<&str>| {
            let node = NodeIR {
                name: "n".into(),
                source: "t".into(),
                server: "1.1.1.1".into(),
                port: 443,
                fingerprint: [0u8; 32],
                protocol: pf_core::Protocol::Trojan { password: "x".into() },
                tls: None,
                transport: None,
            };
            let mut cn = CheckedNode::new(std::sync::Arc::new(node));
            cn.result.country_code = cc.map(|c| c.to_string());
            cn
        };
        let nodes = vec![mk(Some("SG")), mk(Some("US")), mk(None), mk(Some("HK"))];
        let f = CountryFilter::parse(&["SG,HK".to_string()], &[]);
        let (keep, drop) = f.split(nodes);
        assert_eq!(keep.len(), 2);
        assert_eq!(drop.len(), 2);
        assert!(keep.iter().all(|n| ["SG", "HK"].contains(&n.result.country_code.as_deref().unwrap())));
    }

    #[test]
    fn extract_mihomo_bad_proxy_index_formats() {
        // mihomo 常见报错误格式（不同版本）
        assert_eq!(
            extract_mihomo_bad_proxy_index("Parse config error: proxy 3: unknow proxy type"),
            Some(3)
        );
        assert_eq!(
            extract_mihomo_bad_proxy_index("proxy[7]: decode key: illegal base64 data"),
            Some(7)
        );
        // 无序号报错（如分组引用错误）→ None（拒绝发布而非错杀）
        assert_eq!(extract_mihomo_bad_proxy_index("proxy group [选择] not found"), None);
        assert_eq!(extract_mihomo_bad_proxy_index("rules[0] invalid"), None);
    }
}
