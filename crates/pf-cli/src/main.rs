use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use pf_core::config::PublisherConfig;
use pf_core::AppConfig;
use pf_engine::Engine;
use pf_storage::NodeStore;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;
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
            let (report, _) = engine.run_once().await?;
            info!(
                raw = report.collected_raw_nodes,
                unique = report.unique_nodes,
                tcp = report.tcp_passed,
                alive = report.alive_nodes,
                published_nodes = report.speed_passed,
                final_verify_rate = report.final_verify_rate,
                failed_sources = report.failed_sources,
                elapsed_secs = report.elapsed_secs,
                "one-shot run finished"
            );
            if let Ok(summary_json) = serde_json::to_string(&report) {
                println!("SUMMARY_JSON={summary_json}");
            }

            // N8: 语义化退出码：0=全成功，2=全源失败(raw=0)，3=部分源失败但有产出
            if report.collected_raw_nodes == 0 && report.failed_sources > 0 {
                std::process::exit(2);
            } else if report.failed_sources > 0 {
                std::process::exit(3);
            }
            Ok(())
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
