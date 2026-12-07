use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    /// 可选上游采集代理（例如 "http://127.0.0.1:7890"），默认留空即可通过启动镜像竞速直连
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub collectors: Vec<CollectorConfig>,
    #[serde(default)]
    pub checker: CheckerConfig,
    #[serde(default)]
    pub outputs: Vec<OutputProfile>,
    #[serde(default)]
    pub publishers: Vec<PublisherConfig>,
    #[serde(default)]
    pub server: ServerConfig,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CollectorConfig {
    AutoPool {
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
    },
    HttpSub {
        name: String,
        url: String,
        #[serde(default = "default_true")]
        enabled: bool,
    },
    WebFuzz {
        name: String,
        url: String,
        #[serde(default = "default_true")]
        enabled: bool,
    },
    TelegramChannel {
        name: String,
        channel: String,
        #[serde(default = "default_max_pages")]
        max_pages: usize,
        #[serde(default = "default_true")]
        enabled: bool,
    },
    GithubSearch {
        name: String,
        query: String,
        #[serde(default = "default_max_repos")]
        max_repos: usize,
        token_env: Option<String>,
        #[serde(default = "default_true")]
        enabled: bool,
    },
}

fn default_true() -> bool {
    true
}
fn default_max_pages() -> usize {
    3
}
fn default_max_repos() -> usize {
    8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckerConfig {
    #[serde(default = "default_channel_capacity")]
    pub channel_capacity: usize,
    #[serde(default = "default_tcp_concurrency")]
    pub tcp_concurrency: usize,
    #[serde(default = "default_alive_concurrency")]
    pub alive_concurrency: usize,
    #[serde(default = "default_unlock_concurrency")]
    pub unlock_concurrency: usize,
    #[serde(default = "default_speed_concurrency")]
    pub speed_concurrency: usize,
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    #[serde(default = "default_batch_concurrency")]
    pub batch_concurrency: usize,
    /// 单轮常驻 sing-box 内核载入节点数（默认 400）
    #[serde(default = "default_max_singbox_nodes")]
    pub max_singbox_nodes: usize,
    /// 最大检测轮数（默认 6 轮，0 表示不限轮数直到测完或凑齐 target_nodes）
    #[serde(default = "default_max_rounds")]
    pub max_rounds: usize,
    /// 达到目标高质量节点数后立即提前收尾（0 表示全量）
    #[serde(default = "default_target_nodes")]
    pub target_nodes: usize,
    /// N6: 最低发布保底数量（低于此数自动降档速率门槛，0 表示不保底）
    #[serde(default = "default_min_publish")]
    pub min_publish: usize,
    /// R1: 双内核终验——发布前在 sing-box 复验基础上再用 mihomo 复验一遍，双内核全过才发布
    #[serde(default = "default_true")]
    pub dual_kernel_reverify: bool,
    /// R1: mihomo (Clash Meta) 内核二进制路径；文件缺失时自动跳过双内核复验并告警（优雅降级）
    #[serde(default = "default_mihomo_bin")]
    pub mihomo_bin: String,
    /// R3: 终验失败节点延迟复测一次再判死（给分钟级抖动节点二次机会）
    #[serde(default = "default_true")]
    pub final_reverify_retry: bool,
    /// R3: 终验失败后的延迟复测间隔毫秒数
    #[serde(default = "default_final_retry_delay_ms")]
    pub final_retry_delay_ms: u64,
    #[serde(default = "default_tcp_timeout_ms")]
    pub tcp_timeout_ms: u64,
    #[serde(default = "default_alive_timeout_ms")]
    pub alive_timeout_ms: u64,
    #[serde(default = "default_speed_timeout_ms")]
    pub speed_timeout_ms: u64,
    #[serde(default = "default_speed_max_bytes")]
    pub speed_max_bytes: usize,
    #[serde(default = "default_true")]
    pub enable_unlock: bool,
    #[serde(default = "default_true")]
    pub enable_speed: bool,
    #[serde(default = "default_alive_url")]
    pub alive_test_url: String,
    #[serde(default = "default_speed_url")]
    pub speed_test_url: String,
    /// 最低实测下载速率门槛（默认 0.5 Mbps，过滤 0.0Mbps 无效/极慢节点）
    #[serde(default = "default_min_speed_mbps")]
    pub min_speed_mbps: f32,
    #[serde(default = "default_singbox_bin")]
    pub singbox_bin: String,
    pub geoip_db_path: Option<String>,
    pub asn_db_path: Option<String>,
}

impl Default for CheckerConfig {
    fn default() -> Self {
        Self {
            channel_capacity: default_channel_capacity(),
            tcp_concurrency: default_tcp_concurrency(),
            alive_concurrency: default_alive_concurrency(),
            unlock_concurrency: default_unlock_concurrency(),
            speed_concurrency: default_speed_concurrency(),
            batch_size: default_batch_size(),
            batch_concurrency: default_batch_concurrency(),
            max_singbox_nodes: default_max_singbox_nodes(),
            max_rounds: default_max_rounds(),
            target_nodes: default_target_nodes(),
            min_publish: default_min_publish(),
            dual_kernel_reverify: true,
            mihomo_bin: default_mihomo_bin(),
            final_reverify_retry: true,
            final_retry_delay_ms: default_final_retry_delay_ms(),
            tcp_timeout_ms: default_tcp_timeout_ms(),
            alive_timeout_ms: default_alive_timeout_ms(),
            speed_timeout_ms: default_speed_timeout_ms(),
            speed_max_bytes: default_speed_max_bytes(),
            enable_unlock: true,
            enable_speed: true,
            alive_test_url: default_alive_url(),
            speed_test_url: default_speed_url(),
            min_speed_mbps: default_min_speed_mbps(),
            singbox_bin: default_singbox_bin(),
            geoip_db_path: None,
            asn_db_path: None,
        }
    }
}

fn default_channel_capacity() -> usize {
    4096
}
fn default_tcp_concurrency() -> usize {
    1000
}
fn default_alive_concurrency() -> usize {
    250
}
fn default_unlock_concurrency() -> usize {
    64
}
fn default_speed_concurrency() -> usize {
    48
}
fn default_batch_size() -> usize {
    400
}
fn default_batch_concurrency() -> usize {
    1
}
fn default_max_singbox_nodes() -> usize {
    400
}
fn default_max_rounds() -> usize {
    6
}
fn default_target_nodes() -> usize {
    250
}
fn default_min_publish() -> usize {
    10
}
fn default_mihomo_bin() -> String {
    "mihomo".to_string()
}
fn default_final_retry_delay_ms() -> u64 {
    1500
}
fn default_tcp_timeout_ms() -> u64 {
    1200
}
fn default_alive_timeout_ms() -> u64 {
    4500
}
fn default_speed_timeout_ms() -> u64 {
    5000
}
fn default_speed_max_bytes() -> usize {
    4 * 1024 * 1024
}
fn default_alive_url() -> String {
    "http://www.gstatic.com/generate_204".to_string()
}
fn default_speed_url() -> String {
    "https://speed.cloudflare.com/__down?bytes=4194304".to_string()
}
fn default_min_speed_mbps() -> f32 {
    0.5
}
fn default_singbox_bin() -> String {
    "sing-box".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputProfile {
    pub name: String,
    pub format: String,
    pub filename: String,
    pub rename_template: Option<String>,
    pub max_nodes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PublisherConfig {
    Local {
        dir: String,
    },
    GithubGist {
        gist_id: String,
        token_env: String,
    },
    WebDav {
        url: String,
        username_env: Option<String>,
        password_env: Option<String>,
    },
    /// R5: 通用 HTTP Webhook（PUT/POST 到任意订阅服务，可选 Bearer 鉴权）
    HttpHook {
        url: String,
        #[serde(default = "default_http_method")]
        method: String,
        token_env: Option<String>,
        #[serde(default = "default_http_content_type")]
        content_type: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: String,
    pub auth_token: Option<String>,
    pub cron: Option<String>,
    #[serde(default = "default_db_path")]
    pub db_path: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            auth_token: None,
            cron: None,
            db_path: default_db_path(),
        }
    }
}

fn default_bind() -> String {
    "127.0.0.1:8080".to_string()
}
fn default_http_method() -> String {
    "POST".to_string()
}
fn default_http_content_type() -> String {
    "text/plain; charset=utf-8".to_string()
}
fn default_db_path() -> String {
    "sqlite://./data/proxyforge.db?mode=rwc".to_string()
}
