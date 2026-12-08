use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use pf_core::config::PublisherConfig;
use pf_core::{AppConfig, CoreError};
use pf_engine::Engine;
use pf_storage::NodeStore;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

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
target_nodes = 250
min_publish = 10
dual_kernel_reverify = true
# 内核优先在可执行文件同目录与 PATH 中查找（缺失时自动优雅降级）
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
max_repos = 8

[[outputs]]
name = "clash-meta"
format = "clash"
filename = "clash.yaml"
rename_template = "{{ flag }} {{ country }} | {{ speed }}Mbps | {{ latency }}ms{% if unlocks %} | {{ unlocks }}{% endif %}"
max_nodes = 300

[[outputs]]
name = "singbox-json"
format = "singbox"
filename = "singbox.json"
rename_template = "{{ flag }} {{ country }} | {{ speed }}Mbps | {{ latency }}ms{% if unlocks %} | {{ unlocks }}{% endif %}"
max_nodes = 300

[[outputs]]
name = "base64-sub"
format = "base64"
filename = "sub.txt"
rename_template = "{{ flag }} {{ country }} | {{ speed }}Mbps | {{ latency }}ms{% if unlocks %} | {{ unlocks }}{% endif %}"
max_nodes = 300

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

    // U1: 内核二进制（sing-box / mihomo）PATH 中找不到时回退到可执行文件同目录
    resolve_kernel_bins(&mut config);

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
        Some(Commands::Run { no_db, out_dir }) => {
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

            let store = if no_db {
                None
            } else {
                Some(NodeStore::connect(&config.server.db_path).await?)
            };
            let engine = Engine::new(config, store);
            let run_result = engine.run_once().await;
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

/// U1: sing-box / mihomo 内核解析——PATH 与可执行文件同目录两级回退（Windows 自动补 .exe）
fn resolve_kernel_bins(config: &mut AppConfig) {
    config.checker.singbox_bin = resolve_kernel_bin(&config.checker.singbox_bin);
    config.checker.mihomo_bin = resolve_kernel_bin(&config.checker.mihomo_bin);
}

fn resolve_kernel_bin(bin: &str) -> String {
    if Path::new(bin).exists() || in_path(bin) {
        return bin.to_string();
    }
    let Ok(exe) = std::env::current_exe() else {
        return bin.to_string();
    };
    let Some(dir) = exe.parent() else {
        return bin.to_string();
    };
    let Some(name) = Path::new(bin).file_name().and_then(|s| s.to_str()) else {
        return bin.to_string();
    };
    let candidate = if cfg!(windows) {
        dir.join(format!("{name}.exe"))
    } else {
        dir.join(name)
    };
    if candidate.is_file() {
        info!(bin = %candidate.display(), "kernel binary resolved next to executable");
        return candidate.to_string_lossy().into_owned();
    }
    bin.to_string()
}

fn in_path(bin: &str) -> bool {
    let path = std::env::var("PATH").unwrap_or_default();
    let sep = if cfg!(windows) { ';' } else { ':' };
    path.split(sep).any(|dir| {
        let candidate = if cfg!(windows) {
            PathBuf::from(dir).join(format!("{bin}.exe"))
        } else {
            PathBuf::from(dir).join(bin)
        };
        candidate.is_file()
    })
}
