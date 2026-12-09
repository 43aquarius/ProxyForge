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
    /// 运行纪律：防并发锁 / 战报文件 / 心跳文件（对应军火库会话的 pnh.lock + last-run.json + heartbeat）
    #[serde(default)]
    pub engine: EngineConfig,
    /// 跨次合并军火库：累积多轮验证结果的独立订阅输出（对应军火库会话的 merged 库）
    #[serde(default)]
    pub library: LibraryConfig,
    /// v0.7.0 国家过滤：指定只保留 / 排除某些国家的节点（空 = 不限制）
    #[serde(default)]
    pub filter: FilterConfig,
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
    /// v0.8.0：远程订阅清单采集器（每行一个订阅 URL，支持 # 注释 / * 子清单 / EOF）
    RemoteList {
        name: String,
        url: String,
        /// 最多展开多少条子订阅（默认 30）
        #[serde(default = "default_remote_max_subs")]
        max_subs: usize,
        #[serde(default = "default_true")]
        enabled: bool,
    },
}

/// v0.7.0 国家过滤配置：include 非空时只保留命中国家；exclude 优先排除；国别码大小写不敏感
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilterConfig {
    /// 只保留这些国家的节点（ISO 3166-1 两位码，如 ["SG", "US"]；空 = 不限制）
    #[serde(default)]
    pub include_countries: Vec<String>,
    /// 排除这些国家的节点（如 ["IR", "RU"]；空 = 不排除）
    #[serde(default)]
    pub exclude_countries: Vec<String>,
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
fn default_remote_max_subs() -> usize {
    30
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
    /// v0.8.0：测速地址池（非空时随机选用，避免单测速源被节点屏蔽；为空则用内置池+speed_test_url）
    #[serde(default)]
    pub speed_test_urls: Vec<String>,
    /// v0.8.0：启用 IP 欺诈风险分（Scamalytics，影响评分与排序；默认关闭以节省请求）
    #[serde(default)]
    pub enable_ip_risk: bool,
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
            speed_test_urls: Vec::new(),
            enable_ip_risk: false,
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
    /// 专项国置顶（如 ["US"]）：命中国别组的节点与分组排在最前（对应军火库 US 专项组）
    #[serde(default)]
    pub focus_countries: Option<Vec<String>>,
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
    /// v0.8.0：S3 兼容对象存储（Cloudflare R2 / MinIO / 阿里云 OSS 等，SigV4 鉴权）
    S3 {
        /// 端点，如 https://<account>.r2.cloudflarestorage.com 或 http://127.0.0.1:9000
        endpoint: String,
        bucket: String,
        /// 地域（R2 用 auto；AWS 默认 us-east-1）
        #[serde(default = "default_s3_region")]
        region: String,
        /// access key / secret key 的环境变量名
        access_key_env: String,
        secret_key_env: String,
        /// 是否 path-style（MinIO/R2 默认 true；AWS 虚拟主机风格可设 false）
        #[serde(default = "default_true")]
        path_style: bool,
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
    "127.0.0.1:7210".to_string()
}
fn default_http_method() -> String {
    "POST".to_string()
}
fn default_http_content_type() -> String {
    "text/plain; charset=utf-8".to_string()
}
fn default_s3_region() -> String {
    "auto".to_string()
}
fn default_db_path() -> String {
    "sqlite://./data/proxyforge.db?mode=rwc".to_string()
}

/// 运行纪律配置（G5 防并发锁 / G6 战报落盘）：对齐军火库会话的 pnh.lock / last-run.json / 心跳战报
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    /// 防并发锁文件路径（如 "./data/proxyforge.lock"）；留空不启用。
    /// run / ingest / serve-cron 全部共享该锁；陈锁超过 lock_stale_secs 自动回收
    #[serde(default)]
    pub lock_file: Option<String>,
    /// 陈锁判定阈值秒数（默认 1500 秒 = 25 分钟，与军火库会话一致）
    #[serde(default = "default_lock_stale_secs")]
    pub lock_stale_secs: u64,
    /// 战报文件路径（如 "./data/last-run.json"）：每轮 run/ingest 结束后原子写入完整 RunReport
    #[serde(default)]
    pub report_file: Option<String>,
    /// 心跳文件路径（如 "./data/heartbeat.log"）：每轮结束追加一行机器可读摘要
    #[serde(default)]
    pub heartbeat_file: Option<String>,
    /// v0.7.0 防自动删除：近 N 天内验证通过的节点自动并入本轮发布集（0 = 关闭保留）
    #[serde(default = "default_retain_days")]
    pub retain_days: u32,
    /// v0.7.0 保留合并上限（防订阅无限膨胀）
    #[serde(default = "default_retain_max_nodes")]
    pub retain_max_nodes: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            lock_file: None,
            lock_stale_secs: default_lock_stale_secs(),
            report_file: None,
            heartbeat_file: None,
            retain_days: default_retain_days(),
            retain_max_nodes: default_retain_max_nodes(),
        }
    }
}

fn default_retain_days() -> u32 {
    3
}
fn default_retain_max_nodes() -> usize {
    800
}

fn default_lock_stale_secs() -> u64 {
    1500
}

/// 跨次合并军火库（G1）：把多轮验证结果累积成一份常青订阅，对齐军火库会话的 merged 库
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LibraryConfig {
    /// 是否启用军火库输出（默认 false）
    #[serde(default = "default_false")]
    pub enabled: bool,
    /// 每轮 run 后自动吸收并重渲染军火库（默认 true；false 时只能通过 `proxyforge library` 手动渲染）
    #[serde(default = "default_true")]
    pub absorb_runs: bool,
    /// 军火库最大节点数（默认 120，按稳定轮数 + EMA 评分择优截断）
    #[serde(default = "default_library_max_nodes")]
    pub max_nodes: usize,
    /// 宽容保留天数（默认 14）：最近一次验证通过超过 N 天的节点逐出军火库（对齐军火库会话 grace 语义）
    #[serde(default = "default_grace_days")]
    pub grace_days: u32,
    /// 入库门槛：历史成功轮数 ≥ N 才进军火库（默认 0 = 不设门槛）
    #[serde(default = "default_min_success_runs")]
    pub min_success_runs: i64,
    /// 逐出门槛：连续失败轮数 ≥ N 的节点不进军火库（默认 5，比 strike 冷宫的 3 略宽容）
    #[serde(default = "default_max_fail_count")]
    pub max_fail_count: i64,
    /// 专项国置顶（如 ["US"]）：命中国别的节点在军火库中排序最前，对应分组紧随稳定核
    #[serde(default)]
    pub focus_countries: Vec<String>,
    /// 军火库输出档（复用 OutputProfile，可多格式多目标）
    #[serde(default)]
    pub outputs: Vec<OutputProfile>,
}

impl Default for LibraryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            absorb_runs: true,
            max_nodes: default_library_max_nodes(),
            grace_days: default_grace_days(),
            min_success_runs: default_min_success_runs(),
            max_fail_count: default_max_fail_count(),
            focus_countries: Vec::new(),
            outputs: Vec::new(),
        }
    }
}

fn default_false() -> bool {
    false
}
fn default_library_max_nodes() -> usize {
    120
}
fn default_grace_days() -> u32 {
    14
}
fn default_min_success_runs() -> i64 {
    0
}
fn default_max_fail_count() -> i64 {
    5
}
