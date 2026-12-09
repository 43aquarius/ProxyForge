use bitflags::bitflags;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// 32 字节确定性指纹，用于 O(1) 结构化去重
pub type NodeFingerprint = [u8; 32];

/// 采集器吐出的原始载荷
#[derive(Debug, Clone)]
pub struct RawPayload {
    pub source_name: String,
    pub content: String,
    pub fetched_at: DateTime<Utc>,
}

/// 统一节点中间表示（IR）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeIR {
    pub fingerprint: NodeFingerprint,
    pub name: String,
    pub source: String,
    pub server: String,
    pub port: u16,
    pub protocol: Protocol,
    pub tls: Option<TlsConfig>,
    pub transport: Option<TransportConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Protocol {
    Shadowsocks {
        method: String,
        password: String,
        plugin: Option<String>,
        plugin_opts: Option<String>,
    },
    Vmess {
        uuid: String,
        alter_id: u16,
        security: String,
    },
    Vless {
        uuid: String,
        flow: Option<String>,
        encryption: Option<String>,
    },
    Trojan {
        password: String,
    },
    Hysteria2 {
        password: String,
        obfs: Option<String>,
        obfs_password: Option<String>,
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
        /// 端口跳跃范围（如 "20000-30000"，来自 `hysteria2://host:443,20000-30000`）
        #[serde(default)]
        ports: Option<String>,
    },
    Tuic {
        uuid: String,
        password: String,
        congestion_control: Option<String>,
        udp_relay_mode: Option<String>,
    },
    /// 无认证或有认证的 SOCKS5 代理（订阅中常见 `socks5://user:pass@host:port`）
    Socks5 {
        username: Option<String>,
        password: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    pub enabled: bool,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub insecure: bool,
    pub reality: Option<RealityConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealityConfig {
    pub public_key: String,
    pub short_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum TransportConfig {
    Ws {
        path: String,
        headers: BTreeMap<String, String>,
    },
    Grpc {
        service_name: String,
    },
    HttpUpgrade {
        path: String,
        host: Option<String>,
    },
    H2 {
        path: String,
        host: Vec<String>,
    },
}

bitflags! {
    /// 使用 8 字节位图压缩流媒体与 AI 解锁状态
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
    pub struct UnlockFlags: u64 {
        const NETFLIX        = 1 << 0;
        const DISNEY_PLUS    = 1 << 1;
        const YOUTUBE_PREM   = 1 << 2;
        const TIKTOK         = 1 << 3;
        const OPENAI         = 1 << 4;
        const CLAUDE         = 1 << 5;
        const GEMINI         = 1 << 6;
        const SPOTIFY        = 1 << 7;
        const PRIME_VIDEO    = 1 << 8;
        const HBO_MAX        = 1 << 9;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpType {
    #[default]
    Unknown,
    Residential,
    Isp,
    Datacenter,
    Mobile,
}

/// 节点检测结果元数据
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CheckResult {
    pub tcp_latency_ms: Option<u32>,
    pub http_latency_ms: Option<u32>,
    pub download_mbps: Option<f32>,
    pub exit_ip: Option<String>,
    pub country_code: Option<String>,
    pub asn: Option<u32>,
    pub ip_type: IpType,
    pub unlocks: UnlockFlags,
    /// IP 欺诈风险分（0-100，越高越危险；来自 Scamalytics，仅 enable_ip_risk 时填充）
    #[serde(default)]
    pub ip_risk: Option<u8>,
    pub score: f32,
    pub checked_at: Option<DateTime<Utc>>,
    /// R2: 历史累计验证通过轮数（来自 SQLite 账本，用于稳定核分层发布）
    #[serde(default)]
    pub success_runs: Option<i64>,
}

/// 流水线与转换阶段流转的完整节点对象
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckedNode {
    pub node: Arc<NodeIR>,
    pub result: CheckResult,
    pub display_name: Option<String>,
}

impl CheckedNode {
    pub fn new(node: Arc<NodeIR>) -> Self {
        Self {
            node,
            result: CheckResult::default(),
            display_name: None,
        }
    }
}
