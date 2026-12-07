use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use pf_core::config::PublisherConfig;
use pf_core::{AppConfig, CoreError};
use pf_engine::Engine;
use pf_storage::NodeStore;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "proxyforge",
    version,
    about = "ProxyForge - 高性能 Rust 代理节点自动发现、检测与分发引擎"
)]
struct Cli {
    /// 配置文件路径
    #[arg(short, long, default_value = "config.toml", env = "PF_CONFIG")]
    config: PathBuf,

    /// 日志格式：pretty 或 json
    #[arg(long, default_value = "pretty", env = "PF_LOG_FORMAT")]
    log_format: String,

    #[command(subcommand)]
    command: Commands,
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
    },
    /// 校验配置文件语法与结构
    Validate,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(&cli.log_format);

    let raw_cfg = tokio::fs::read_to_string(&cli.config)
        .await
        .with_context(|| format!("failed to read config file: {}", cli.config.display()))?;
    let mut config: AppConfig = toml::from_str(&raw_cfg)
        .with_context(|| format!("failed to parse TOML config: {}", cli.config.display()))?;

    match cli.command {
        Commands::Validate => {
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
        Commands::Run { no_db, out_dir } => {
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
        Commands::Ingest {
            inputs,
            source_name,
            no_verify,
            verify_rounds,
            verify_interval_secs,
            no_absorb,
        } => {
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
        Commands::Library { sweep } => {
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
        Commands::Serve { run_on_start } => {
            let store = NodeStore::connect(&config.server.db_path).await?;
            let engine = Arc::new(Engine::new(config, Some(store)));
            let _cron_handle = Arc::clone(&engine).spawn_cron_scheduler()?;
            pf_server::serve(engine, run_on_start).await?;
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
