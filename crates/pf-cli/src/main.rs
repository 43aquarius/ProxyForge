use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use pf_core::config::PublisherConfig;
use pf_core::{AppConfig, CoreError};
use pf_engine::Engine;
use pf_storage::NodeStore;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[cfg(feature = "mimalloc-alloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// v0.8.1：注册 mimalloc 激进页回收钩子（`mi_collect(true)` 立即强制回收并归还 OS 页，
/// 配合 Linux glibc `malloc_trim(0)` 同步清理 C 库/SQLite 残留堆页）
fn init_allocator() {
    #[cfg(feature = "mimalloc-alloc")]
    {
        pf_core::memory::register_reclaim_hook(|| unsafe {
            libmimalloc_sys::mi_collect(true);
        });
    }
}


/// U1: 双击即用默认配置——config.toml 缺失时自动生成
/// （内置高产出池采集 → 双内核检测 → ./dist 发布 → SQLite 军火库 → :7210 控制台）
const DEFAULT_CONFIG_TOML: &str = r#"version = 1

# ============================================================
# ProxyForge 双击即用默认配置（config.toml 缺失时自动生成）
# - 控制台: http://127.0.0.1:7210
# - 订阅输出: ./dist/clash.yaml | singbox.json | sub.txt | library.yaml
# - 数据: ./data/proxyforge.db
# ============================================================

[checker]
max_rounds = 6
target_nodes = 400
min_publish = 10
dual_kernel_reverify = true
# 内核解析优先级（v0.7.1）：配置路径 → PATH → 本机已装代理软件携带内核（命中则自动删除包内捆绑副本防重复）
# → 包内捆绑内核 → ./data/kernels 缓存 → 自动下载
# v0.7.1：自动复用本机已运行的代理（Clash Verge / v2rayN / 系统代理），无需配置；也可显式指定：
# proxy_url = "http://127.0.0.1:7890"
singbox_bin = "sing-box"
mihomo_bin = "mihomo"
tcp_timeout_ms = 1200
alive_timeout_ms = 4500
speed_timeout_ms = 5000
speed_max_bytes = 4194304
min_speed_mbps = 0.5
enable_unlock = true
enable_speed = true
geoip_db_path = "./data/GeoLite2-Country.mmdb"
asn_db_path = "./data/GeoLite2-ASN.mmdb"

[[collectors]]
kind = "auto_pool"
name = "builtin-high-yield-pool"

[[collectors]]
kind = "github_search"
name = "gh-auto-discover-clash-v2ray"
query = "free clash v2ray nodes subscribe"
max_repos = 16

# v0.7.1：第二路 GitHub 自动发现（不同关键词，扩大发现的仓库覆盖面）
[[collectors]]
kind = "github_search"
name = "gh-auto-discover-config-aggregator"
query = "v2ray configs aggregator subscription"
max_repos = 12

# v0.8.0：远程订阅清单（AutoMergePublicNodes 精选源清单，一键接入数十个独立订阅）
[[collectors]]
kind = "remote_list"
name = "automerge-source-list"
url = "https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/sources.list"
max_subs = 30

[[outputs]]
name = "clash-meta"
format = "clash"
filename = "clash.yaml"
rename_template = "{{ flag }} {{ country }} | {{ speed }}Mbps | {{ latency }}ms{% if unlocks %} | {{ unlocks }}{% endif %}"
max_nodes = 500

[[outputs]]
name = "singbox-json"
format = "singbox"
filename = "singbox.json"
rename_template = "{{ flag }} {{ country }} | {{ speed }}Mbps | {{ latency }}ms{% if unlocks %} | {{ unlocks }}{% endif %}"
max_nodes = 500

[[outputs]]
name = "base64-sub"
format = "base64"
filename = "sub.txt"
rename_template = "{{ flag }} {{ country }} | {{ speed }}Mbps | {{ latency }}ms{% if unlocks %} | {{ unlocks }}{% endif %}"
max_nodes = 500

[[publishers]]
kind = "local"
dir = "./dist"

[server]
bind = "127.0.0.1:7210"
cron = "0 0 */4 * * *"
db_path = "sqlite://./data/proxyforge.db?mode=rwc"

[engine]
lock_file = "./data/proxyforge.lock"
report_file = "./data/last-run.json"
heartbeat_file = "./data/heartbeat.log"
# v0.7.0 防自动删除：近 3 天验证通过的节点自动并入发布集（0 = 关闭）
retain_days = 3
retain_max_nodes = 800

# v0.7.0 国家或地区过滤：填国别码即可定向采集（空 = 全部国家或地区）
[filter]
include_countries = []
exclude_countries = []

[library]
enabled = true
absorb_runs = true
max_nodes = 120
grace_days = 14
focus_countries = []

[[library.outputs]]
name = "library-clash"
format = "clash"
filename = "library.yaml"
rename_template = "{{ flag }} {{ country }} | {{ speed }}Mbps | {{ latency }}ms{% if runs >= 3 %} | 稳{{ runs }}轮{% endif %}"
max_nodes = 120
"#;

#[derive(Parser)]
#[command(
    name = "proxyforge",
    version,
    about = "ProxyForge - 高性能 Rust 代理节点自动发现、检测与分发引擎",
    subcommand_negates_reqs = true
)]
struct Cli {
    /// 配置文件路径
    #[arg(short, long, default_value = "config.toml", env = "PF_CONFIG")]
    config: PathBuf,

    /// 日志格式：pretty 或 json
    #[arg(long, default_value = "pretty", env = "PF_LOG_FORMAT")]
    log_format: String,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// 一次性执行全链路（适配 GitHub Actions / Cron / 下游 CI 管线）
    Run {
        /// 禁用 SQLite 持久化（适合无状态 CI 环境，依然完整输出 SUMMARY_JSON）
        #[arg(long)]
        no_db: bool,
        /// N8: 命令行覆盖本地发布目录（覆盖 publishers[kind=local].dir）
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// v0.7.0 只保留这些国家或地区的节点（ISO 两位码，逗号分隔，如 "SG,US,JP"；覆盖 [filter]）
        #[arg(long)]
        country: Option<String>,
        /// v0.7.0 排除这些国家或地区的节点（逗号分隔，如 "IR,RU"）
        #[arg(long)]
        exclude_country: Option<String>,
    },
    /// G2: 吸收外部输入（本地 clash.yaml / base64 订阅 / 明文 URI 文件，或 http(s) URL），
    /// 吸收后自动重渲染军火库（library.enabled 时）
    Ingest {
        /// 输入列表：文件路径或 http(s) URL（可多个）
        inputs: Vec<String>,
        /// 溯源名（写入节点 source 字段）
        #[arg(long, default_value = "ingest")]
        source_name: String,
        /// 信任上游，跳过全链路验证直接吸收（仅用于已验证过的上游产物）
        #[arg(long)]
        no_verify: bool,
        /// G3: 三检吸收法总轮数（含首轮全链路；1 = 单检，3 = 三检）
        #[arg(long, default_value_t = 1)]
        verify_rounds: u32,
        /// 同快照多检轮间隔秒数（默认 120，对齐军火库三检法节奏）
        #[arg(long, default_value_t = 120)]
        verify_interval_secs: u64,
        /// 只验证输出报告，不吸收入库
        #[arg(long)]
        no_absorb: bool,
    },
    /// G1: 渲染跨次合并军火库（独立于单轮 run 快照的常青订阅）
    Library {
        /// 渲染前先对库内节点做 TCP 剔死（对齐军火库"合并时自动剔死"）
        #[arg(long)]
        sweep: bool,
    },
    /// 启动常驻服务（HTTP 订阅分发 + Web 控制台 + Cron 定时检测）
    Serve {
        /// 启动后立即执行一次后台自动发现与检测
        #[arg(long)]
        run_on_start: bool,
        /// U1: 禁止启动后自动打开浏览器（无头/服务器环境用）
        #[arg(long)]
        no_open: bool,
    },
    /// U3: 探测本机正在运行的代理软件并自动导入 ProxyForge 配置/订阅
    Deploy {
        /// 只探测并打印导入计划（默认）；加 --apply 才真正写入/热重载
        #[arg(long)]
        apply: bool,
        /// 指定导入目标（默认 auto 自动识别：mihomo|clash|singbox|v2rayn）
        #[arg(long, default_value = "auto")]
        target: String,
        /// 跳过导入前的 mihomo -t / sing-box check 整配置硬校验
        #[arg(long)]
        no_config_check: bool,
    },
    /// 校验配置文件语法与结构
    Validate,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_allocator();
    let cli = Cli::parse();
    init_tracing(&cli.log_format);

    // U1: 双击即用——无子命令且 config.toml 缺失时自动生成默认配置
    if cli.command.is_none() && !cli.config.exists() {
        tokio::fs::write(&cli.config, DEFAULT_CONFIG_TOML)
            .await
            .with_context(|| format!("failed to write default config: {}", cli.config.display()))?;
        info!(path = %cli.config.display(), "config file not found; generated default config (double-click ready mode)");
    }

    let raw_cfg = tokio::fs::read_to_string(&cli.config)
        .await
        .with_context(|| format!("failed to read config file: {}", cli.config.display()))?;
    let mut config: AppConfig = toml::from_str(&raw_cfg)
        .with_context(|| format!("failed to parse TOML config: {}", cli.config.display()))?;

    // v0.7.1：自动复用本机已运行的代理（配置显式 proxy_url 优先；检测 URL / 拉源 /
    // GitHub 发现 / 内核下载等 pf 自身出站请求全部走它，解决"检测 URL 需代理才能访问"）
    if config.proxy_url.as_deref().map_or(true, |s| s.trim().is_empty()) {
        if let Some(p) = pf_core::proxy::detect_system_proxy().await {
            info!(proxy = %p, "auto-detected local proxy will be used for outbound requests");
            config.proxy_url = Some(p);
        }
    }

    // U1: 内核解析（v0.7.1）——配置路径 → PATH → 本机已装代理软件携带内核（命中则删包内
    // 捆绑副本防重复）→ 包内捆绑内核 → ./data/kernels 缓存 → 自动下载
    // validate / ingest --no-verify 不需要内核，跳过下载避免无谓网络等待
    let needs_kernels = !matches!(
        &cli.command,
        Some(Commands::Validate) | Some(Commands::Ingest { no_verify: true, .. })
    );
    resolve_kernel_bins(&mut config, needs_kernels).await;

    match cli.command {
        None => {
            // U1: 双击即用——启动常驻服务并自动打开浏览器控制台
            let store = NodeStore::connect(&config.server.db_path).await?;
            let engine = Arc::new(Engine::new(config, Some(store)));
            let _cron_handle = Arc::clone(&engine).spawn_cron_scheduler()?;
            pf_server::serve(engine, false, true).await?;
            Ok(())
        }
        Some(Commands::Validate) => {
            info!(
                version = config.version,
                collectors = config.collectors.len(),
                outputs = config.outputs.len(),
                publishers = config.publishers.len(),
                bind = %config.server.bind,
                library_enabled = config.library.enabled,
                lock = ?config.engine.lock_file,
                "configuration is valid"
            );
            Ok(())
        }
        Some(Commands::Run {
            no_db,
            out_dir,
            country,
            exclude_country,
        }) => {
            // N8: 支持 --out-dir 动态覆盖本地发布目录
            if let Some(dir) = out_dir {
                let dir_str = dir.to_string_lossy().into_owned();
                let mut replaced = false;
                for p in &mut config.publishers {
                    if let PublisherConfig::Local { dir: d } = p {
                        *d = dir_str.clone();
                        replaced = true;
                    }
                }
                if !replaced {
                    config.publishers.push(PublisherConfig::Local { dir: dir_str });
                }
            }

            // v0.7.0：命令行国家过滤（覆盖 [filter] 配置；未传参 = 用配置文件）
            let run_filter = build_country_filter(country.as_deref(), exclude_country.as_deref());

            let store = if no_db {
                None
            } else {
                Some(NodeStore::connect(&config.server.db_path).await?)
            };
            let engine = Engine::new(config, store);
            let run_result = engine.run_once_with_filter(run_filter).await;
            let (report, _) = match map_busy(run_result) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            info!(
                raw = report.collected_raw_nodes,
                unique = report.unique_nodes,
                tcp = report.tcp_passed,
                alive = report.alive_nodes,
                published_nodes = report.speed_passed,
                final_verify_rate = report.final_verify_rate,
                failed_sources = report.failed_sources,
                library_nodes = ?report.library_nodes,
                elapsed_secs = report.elapsed_secs,
                "one-shot run finished"
            );
            if let Ok(summary_json) = serde_json::to_string(&report) {
                println!("SUMMARY_JSON={summary_json}");
            }

            // N8: 语义化退出码：0=全成功，2=全源失败(raw=0)，3=部分源失败但有产出，4=防并发锁被占
            if report.collected_raw_nodes == 0 && report.failed_sources > 0 {
                std::process::exit(2);
            } else if report.failed_sources > 0 {
                std::process::exit(3);
            }
            Ok(())
        }
        Some(Commands::Ingest {
            inputs,
            source_name,
            no_verify,
            verify_rounds,
            verify_interval_secs,
            no_absorb,
        }) => {
            if inputs.is_empty() {
                anyhow::bail!("ingest requires at least one input (file path or URL)");
            }
            let store = NodeStore::connect(&config.server.db_path).await?;
            let engine = Engine::new(config, Some(store));
            let report = match map_busy(
                engine
                    .ingest(
                        &inputs,
                        &source_name,
                        !no_verify,
                        verify_rounds,
                        verify_interval_secs,
                        !no_absorb,
                    )
                    .await,
            ) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            info!(
                inputs = report.inputs.len(),
                inputs_failed = report.inputs_failed,
                parsed = report.parsed,
                verified = ?report.verified,
                spot_rounds = ?report.spot_rounds,
                admitted = report.admitted,
                rescued = report.rescued,
                all_pass = report.all_pass,
                library_nodes = ?report.library_nodes,
                elapsed_secs = report.elapsed_secs,
                "ingest finished"
            );
            if let Ok(summary_json) = serde_json::to_string(&report) {
                println!("SUMMARY_JSON={summary_json}");
            }
            // 语义化退出码：2=全部输入不可读且零解析
            if report.inputs_failed == report.inputs.len() && report.parsed == 0 {
                std::process::exit(2);
            }
            Ok(())
        }
        Some(Commands::Library { sweep }) => {
            let store = NodeStore::connect(&config.server.db_path).await?;
            let engine = Engine::new(config, Some(store));
            match map_busy(async { engine.render_library(sweep).await }.await) {
                Ok(n) => {
                    info!(nodes = n, "library rendered");
                    println!("LIBRARY_NODES={n}");
                    Ok(())
                }
                Err(e) => return Err(e),
            }
        }
        Some(Commands::Serve { run_on_start, no_open }) => {
            let store = NodeStore::connect(&config.server.db_path).await?;
            let engine = Arc::new(Engine::new(config, Some(store)));
            let _cron_handle = Arc::clone(&engine).spawn_cron_scheduler()?;
            pf_server::serve(engine, run_on_start, !no_open).await?;
            Ok(())
        }
        Some(Commands::Deploy { apply, target, no_config_check }) => {
            let _report = pf_deploy::run(&config, apply, &target, !no_config_check).await?;
            Ok(())
        }
    }
}

fn init_tracing(format: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if format.eq_ignore_ascii_case("json") {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

/// G5: 防并发锁被占用（CoreError::Busy）→ 打日志并以退出码 4 终止；其余错误转 anyhow
fn map_busy<T>(res: Result<T, CoreError>) -> Result<T> {
    match res {
        Ok(v) => Ok(v),
        Err(CoreError::Busy(msg)) => {
            error!(%msg, "another proxyforge instance holds the run lock; exiting with code 4");
            std::process::exit(4);
        }
        Err(e) => Err(anyhow::anyhow!(e)),
    }
}

/// U1 + v0.7.0：内核解析——配置路径 → PATH → 本机已装代理软件携带内核（关键词扫描）
/// → ./data/kernels 缓存 → GitHub 最新 Release 自动下载（直连失败走镜像）
async fn resolve_kernel_bins(config: &mut AppConfig, allow_download: bool) {
    let cache = std::path::PathBuf::from("./data/kernels");
    let entries: [(pf_core::kernel::KernelKind, &mut String); 2] = [
        (
            pf_core::kernel::KernelKind::SingBox,
            &mut config.checker.singbox_bin,
        ),
        (
            pf_core::kernel::KernelKind::Mihomo,
            &mut config.checker.mihomo_bin,
        ),
    ];
    for (kind, slot) in entries {
        let configured = slot.clone();
        match pf_core::kernel::ensure_kernel(
            kind,
            &configured,
            config.proxy_url.as_deref(),
            &cache,
            allow_download,
        )
        .await
        {
            Some(resolved) => {
                info!(
                    kernel = kind.label(),
                    bin = %resolved.path,
                    source = resolved.source,
                    "kernel binary resolved"
                );
                if resolved.path != configured {
                    *slot = resolved.path;
                }
            }
            None => {
                warn!(
                    kernel = kind.label(),
                    bin = %configured,
                    "kernel unresolved; related stages will degrade gracefully"
                );
            }
        }
    }
}

/// v0.7.0：命令行 → CountryFilter（未传参返回 None = 沿用配置文件 [filter]）
fn build_country_filter(
    country: Option<&str>,
    exclude_country: Option<&str>,
) -> Option<pf_engine::CountryFilter> {
    if country.is_none() && exclude_country.is_none() {
        return None;
    }
    let include: Vec<String> = country
        .map(|c| {
            c.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let exclude: Vec<String> = exclude_country
        .map(|c| {
            c.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    Some(pf_engine::CountryFilter::parse(&include, &exclude))
}
