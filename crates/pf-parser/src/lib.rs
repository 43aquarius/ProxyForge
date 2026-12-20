pub mod fingerprint;
pub mod uri;

use dashmap::DashSet;
use fingerprint::compute_fingerprint;
use pf_core::{
    NodeFingerprint, NodeIR, Parser, Protocol, RawPayload, RealityConfig, TlsConfig,
    TransportConfig,
};
use serde_yaml::Value;
use std::collections::BTreeMap;


fn is_public_server(server: &str) -> bool {
    let s = server.trim().to_lowercase();
    if s.is_empty() || s == "localhost" || s == "::1" || s == "0.0.0.0" {
        return false;
    }
    if s.starts_with("127.") || s.starts_with("10.") || s.starts_with("192.168.") || s.starts_with("169.254.") {
        return false;
    }
    true
}

/// 清洗公开订阅里常见的推广/套餐尾巴（如“剩余流量：xx GB”“官网：xxx”），仅保留可读节点名。
fn sanitize_name(raw: &str) -> String {
    let mut s = raw.trim();
    const MARKERS: &[&str] = &[
        "剩余流量", "套餐到期", "距离下次重置", "下次重置", "流量重置", "官网", "客服",
        "紧急通知", "TG群", "电报", "邀请码", "优惠码", "折扣码", "续费", "广告",
    ];
    for marker in MARKERS {
        if let Some(idx) = s.find(marker) {
            s = s[..idx].trim();
        }
    }
    let cleaned: String = s.chars().filter(|c| !c.is_control()).collect();
    let cleaned = cleaned.trim_matches(|c: char| {
        matches!(c, '|' | '丨' | '·' | '-' | '_' | '=' | '/' | '\\' | ' ')
    });
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        raw.trim().to_string()
    } else {
        collapsed.chars().take(80).collect()
    }
}

pub struct UnifiedParser;

impl UnifiedParser {
    /// v0.8.1：流式解析并即时去重——边解析边按 `is_public_server` 与 `dedup` 过滤，
    /// 避免为重复节点分配临时 `Vec<NodeIR>`，显著压低抓取阶段的峰值堆占用。
    /// 返回本次解析出的有效（过滤前）原始节点数。
    pub fn parse_into_dedup(
        &self,
        payload: &RawPayload,
        dedup: &Deduplicator,
        out: &mut Vec<NodeIR>,
    ) -> usize {
        let mut raw_count = 0usize;
        self.parse_streaming(&payload.content, &payload.source_name, |mut node| {
            raw_count += 1;
            if is_public_server(&node.server) && dedup.insert(node.fingerprint) {
                node.name = sanitize_name(&node.name);
                out.push(node);
            }
        });
        raw_count
    }

    fn parse_streaming<F>(&self, raw_content: &str, source_name: &str, mut sink: F)
    where
        F: FnMut(NodeIR),
    {
        let text = raw_content.trim();
        let mut found_any = false;

        // 1. 直接按行解析明文 URI（vmess/vless/trojan/ss/hy2/tuic/socks5）
        for line in text.lines() {
            if let Some(node) = uri::parse_uri(line, source_name) {
                found_any = true;
                sink(node);
            }
        }

        // 2. 若明文 URI 为空，尝试识别 Clash YAML（仅切片解析 proxies: 段落，跳过海量 rules:）
        if !found_any && text.contains("proxies:") {
            found_any = parse_clash_yaml_streaming(text, source_name, &mut sink);
        }

        // 3. 若仍为空，尝试 Base64 解码后再按行解析 URI（作用域结束立即释放解码缓冲）
        if !found_any {
            if let Some(decoded) = uri::decode_base64_flex(text) {
                for line in decoded.lines() {
                    if let Some(node) = uri::parse_uri(line, source_name) {
                        sink(node);
                    }
                }
            }
        }
    }
}

impl Parser for UnifiedParser {
    fn parse(&self, payload: &RawPayload) -> Vec<NodeIR> {
        let mut nodes = Vec::new();
        self.parse_streaming(&payload.content, &payload.source_name, |mut node| {
            if is_public_server(&node.server) {
                node.name = sanitize_name(&node.name);
                nodes.push(node);
            }
        });
        nodes
    }
}

/// 从完整 Clash YAML 中零拷贝切片提取顶层 `proxies:` 段落，跳过 `rules:` / `proxy-groups:` /
/// `rule-providers:` 等占体积 60–80% 的无关区段，大幅降低 `serde_yaml::Value` 峰值堆分配。
fn extract_clash_proxies_section(yaml_text: &str) -> Option<&str> {
    let bytes = yaml_text.as_bytes();
    let mut offset = 0usize;
    let mut start: Option<usize> = None;

    for line in yaml_text.split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();

        let stripped = line.strip_prefix('\u{feff}').unwrap_or(line);
        if start.is_none() {
            if let Some(after) = stripped.strip_prefix("proxies:") {
                let rest = after.trim();
                if rest.is_empty() || rest.starts_with('#') || rest.starts_with('[') {
                    let bom_len = line.len() - stripped.len();
                    start = Some(line_start + bom_len);
                }
            }
        } else {
            let trimmed = stripped.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let first = stripped.as_bytes()[0];
            // 遇到下一个顶层键（无缩进、非列表项、非 flow 闭合符）即终止
            if !first.is_ascii_whitespace() && first != b'-' && first != b']' && first != b'}' {
                return Some(&yaml_text[start.unwrap()..line_start]);
            }
        }
    }

    start.map(|s| &yaml_text[s..bytes.len()])
}

/// 解析 Clash / Clash Meta YAML 中的 proxies 节点列表（流式回调）
fn parse_clash_yaml_streaming<F>(yaml_text: &str, source: &str, sink: &mut F) -> bool
where
    F: FnMut(NodeIR),
{
    let doc = extract_clash_proxies_section(yaml_text)
        .and_then(|section| serde_yaml::from_str::<Value>(section).ok())
        .filter(|d| d.get("proxies").and_then(|v| v.as_sequence()).is_some())
        .or_else(|| serde_yaml::from_str::<Value>(yaml_text).ok());

    let Some(doc) = doc else {
        return false;
    };
    let Some(proxies) = doc.get("proxies").and_then(|v| v.as_sequence()) else {
        return false;
    };

    let mut found = false;
    for p in proxies {
        if let Some(node) = parse_clash_proxy_item(p, source) {
            found = true;
            sink(node);
        }
    }
    found
}

fn str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

fn u16_field(v: &Value, key: &str) -> Option<u16> {
    v.get(key).and_then(|x| {
        x.as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
    })
}

fn bool_field(v: &Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn parse_clash_proxy_item(p: &Value, source: &str) -> Option<NodeIR> {
    let kind = str_field(p, "type")?.to_lowercase();
    let server = str_field(p, "server")?.trim().to_string();
    let port = u16_field(p, "port")?;
    if server.is_empty() || port == 0 {
        return None;
    }
    let name = str_field(p, "name")
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let protocol = match kind.as_str() {
        "ss" | "shadowsocks" => Protocol::Shadowsocks {
            method: str_field(p, "cipher")?.to_string(),
            password: str_field(p, "password").unwrap_or_default().to_string(),
            plugin: str_field(p, "plugin").map(str::to_string),
            plugin_opts: None,
        },
        "vmess" => Protocol::Vmess {
            uuid: str_field(p, "uuid")?.to_string(),
            alter_id: u16_field(p, "alterId").unwrap_or(0),
            security: str_field(p, "cipher").unwrap_or("auto").to_string(),
        },
        "vless" => Protocol::Vless {
            uuid: str_field(p, "uuid")?.to_string(),
            flow: str_field(p, "flow").map(str::to_string),
            encryption: None,
        },
        "trojan" => Protocol::Trojan {
            password: str_field(p, "password")?.to_string(),
        },
        "hysteria2" | "hy2" => Protocol::Hysteria2 {
            password: str_field(p, "password")?.to_string(),
            obfs: str_field(p, "obfs").map(str::to_string),
            obfs_password: str_field(p, "obfs-password").map(str::to_string),
            up_mbps: u16_field(p, "up")
                .or_else(|| u16_field(p, "up-mbps"))
                .map(|v| v as u32),
            down_mbps: u16_field(p, "down")
                .or_else(|| u16_field(p, "down-mbps"))
                .map(|v| v as u32),
            ports: str_field(p, "ports").map(str::to_string),
        },
        "tuic" => Protocol::Tuic {
            uuid: str_field(p, "uuid")?.to_string(),
            password: str_field(p, "password").unwrap_or_default().to_string(),
            congestion_control: str_field(p, "congestion-controller").map(str::to_string),
            udp_relay_mode: str_field(p, "udp-relay-mode").map(str::to_string),
        },
        "socks5" | "socks" => Protocol::Socks5 {
            username: str_field(p, "username").map(str::to_string),
            password: str_field(p, "password").map(str::to_string),
        },
        _ => return None,
    };

    let tls_enabled = bool_field(p, "tls")
        || matches!(kind.as_str(), "trojan" | "hysteria2" | "hy2" | "tuic");
    let reality = p.get("reality-opts").and_then(|ro| {
        let pbk = str_field(ro, "public-key")?;
        Some(RealityConfig {
            public_key: pbk.to_string(),
            short_id: str_field(ro, "short-id").map(str::to_string),
        })
    });
    let tls = if tls_enabled || reality.is_some() {
        Some(TlsConfig {
            enabled: true,
            sni: str_field(p, "servername")
                .or_else(|| str_field(p, "sni"))
                .map(str::to_string),
            alpn: p
                .get("alpn")
                .and_then(|v| v.as_sequence())
                .map(|seq| {
                    seq.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            fingerprint: str_field(p, "client-fingerprint").map(str::to_string),
            insecure: bool_field(p, "skip-cert-verify"),
            reality,
        })
    } else {
        None
    };

    let transport = match str_field(p, "network") {
        Some("ws") => {
            let ws_opts = p.get("ws-opts");
            let path = ws_opts
                .and_then(|o| str_field(o, "path"))
                .unwrap_or("/")
                .to_string();
            let mut headers = BTreeMap::new();
            if let Some(hmap) = ws_opts
                .and_then(|o| o.get("headers"))
                .and_then(|h| h.as_mapping())
            {
                for (k, v) in hmap {
                    if let (Some(ks), Some(vs)) = (k.as_str(), v.as_str()) {
                        headers.insert(ks.to_string(), vs.to_string());
                    }
                }
            }
            Some(TransportConfig::Ws { path, headers })
        }
        Some("grpc") => {
            let service_name = p
                .get("grpc-opts")
                .and_then(|o| str_field(o, "grpc-service-name"))
                .unwrap_or_default()
                .to_string();
            Some(TransportConfig::Grpc { service_name })
        }
        Some("h2") | Some("http") => {
            // mihomo 用 network:http + http-opts；部分源用 network:h2 + h2-opts
            let opts = p.get("h2-opts").or_else(|| p.get("http-opts"));
            let path = opts
                .and_then(|o| o.get("path"))
                .and_then(|v| match v.as_str() {
                    Some(s) => Some(s.to_string()),
                    None => v
                        .as_sequence()
                        .and_then(|seq| seq.first())
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string()),
                })
                .unwrap_or_else(|| "/".to_string())
                .to_string();
            let host = opts
                .and_then(|o| o.get("host"))
                .and_then(|h| match h.as_str() {
                    Some(s) => Some(s.to_string()),
                    None => h.as_sequence().map(|seq| {
                        seq.iter()
                            .filter_map(|x| x.as_str())
                            .map(|s| s.to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                    }),
                })
                .unwrap_or_default();
            Some(TransportConfig::H2 {
                path,
                host: host
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
            })
        }
        Some("httpupgrade") => {
            let opts = p.get("httpupgrade-opts");
            Some(TransportConfig::HttpUpgrade {
                path: opts
                    .and_then(|o| str_field(o, "path"))
                    .unwrap_or("/")
                    .to_string(),
                host: opts
                    .and_then(|o| str_field(o, "host"))
                    .map(str::to_string),
            })
        }
        _ => None,
    };

    let mut node = NodeIR {
        fingerprint: [0u8; 32],
        name,
        source: source.to_string(),
        server,
        port,
        protocol,
        tls,
        transport,
    };
    node.fingerprint = compute_fingerprint(&node);
    Some(node)
}

#[derive(Default)]
pub struct Deduplicator {
    seen: DashSet<NodeFingerprint>,
}

impl Deduplicator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, fp: NodeFingerprint) -> bool {
        self.seen.insert(fp)
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use chrono::Utc;

    #[test]
    fn test_parse_vless_and_dedup() {
        let raw = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&sni=apple.com&pbk=abc#NodeA\n\
                   vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&sni=apple.com&pbk=abc#NodeB_Rename";
        let payload = RawPayload {
            source_name: "test".into(),
            content: raw.into(),
            fetched_at: Utc::now(),
        };

        let parser = UnifiedParser;
        let nodes = parser.parse(&payload);
        assert_eq!(nodes.len(), 2);

        let dedup = Deduplicator::new();
        assert!(dedup.insert(nodes[0].fingerprint));
        assert!(!dedup.insert(nodes[1].fingerprint));
    }

    #[test]
    fn test_parse_clash_yaml() {
        let yaml = r#"
proxies:
  - name: "HK-01"
    type: trojan
    server: example.org
    port: 443
    password: secret
    sni: example.org
"#;
        let payload = RawPayload {
            source_name: "clash-test".into(),
            content: yaml.into(),
            fetched_at: Utc::now(),
        };
        let nodes = UnifiedParser.parse(&payload);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "HK-01");
    }

    #[test]
    fn test_parse_socks5_and_hy2_port_hopping() {
        let raw = "socks5://user:pass@1.2.3.4:1080#socks-node\n\
                   hysteria2://pw@example.com:443,20000-30000?sni=example.com#hy2-hop";
        let payload = RawPayload {
            source_name: "test".into(),
            content: raw.into(),
            fetched_at: Utc::now(),
        };
        let nodes = UnifiedParser.parse(&payload);
        assert_eq!(nodes.len(), 2);

        match &nodes[0].protocol {
            Protocol::Socks5 { username, password } => {
                assert_eq!(username.as_deref(), Some("user"));
                assert_eq!(password.as_deref(), Some("pass"));
            }
            other => panic!("expected socks5, got {other:?}"),
        }
        match &nodes[1].protocol {
            Protocol::Hysteria2 { ports, .. } => {
                assert_eq!(ports.as_deref(), Some("20000-30000"));
            }
            other => panic!("expected hysteria2, got {other:?}"),
        }
        assert_eq!(nodes[1].port, 443);
    }

    #[test]
    fn test_trojan_ws_transport() {
        let raw = "trojan://pw@example.com:443?type=ws&host=cdn.example.com&path=%2Fws&sni=example.com#tr-ws";
        let payload = RawPayload {
            source_name: "test".into(),
            content: raw.into(),
            fetched_at: Utc::now(),
        };
        let nodes = UnifiedParser.parse(&payload);
        assert_eq!(nodes.len(), 1);
        match &nodes[0].transport {
            Some(TransportConfig::Ws { path, headers }) => {
                assert_eq!(path, "/ws");
                assert_eq!(headers.get("Host").map(String::as_str), Some("cdn.example.com"));
            }
            other => panic!("expected ws transport, got {other:?}"),
        }
    }

    #[test]
    fn test_vmess_h2_transport() {
        let vm = serde_json::json!({
            "v": "2", "ps": "h2-node", "add": "example.com", "port": "443",
            "id": "11111111-2222-3333-4444-555555555555", "aid": "0", "scy": "auto",
            "net": "h2", "host": "a.example.com,b.example.com", "path": "/h2",
            "tls": "tls", "sni": "example.com"
        });
        let raw = format!("vmess://{}", base64::engine::general_purpose::STANDARD.encode(vm.to_string()));
        let payload = RawPayload {
            source_name: "test".into(),
            content: raw,
            fetched_at: Utc::now(),
        };
        let nodes = UnifiedParser.parse(&payload);
        assert_eq!(nodes.len(), 1);
        match &nodes[0].transport {
            Some(TransportConfig::H2 { path, host }) => {
                assert_eq!(path, "/h2");
                assert_eq!(host, &vec!["a.example.com".to_string(), "b.example.com".to_string()]);
            }
            other => panic!("expected h2 transport, got {other:?}"),
        }
    }

    #[test]
    fn test_sanitize_promo_tail() {
        assert_eq!(sanitize_name("香港 01 | 剩余流量：100GB"), "香港 01");
        assert_eq!(sanitize_name("日本 02 官网：xxx.com"), "日本 02");
        assert_eq!(sanitize_name("新加坡-节点"), "新加坡-节点");
    }

    #[test]
    fn test_ss2022_percent_decode_and_validation() {
        let valid_uri = "ss://2022-blake3-chacha20-poly1305:8yO3vN4qR7tU9wX2yZ5aB8cD1eF4gH7jK0lM3BaZo5Y%3D@47.254.167.157:443#SS2022_OK";
        let p1 = RawPayload {
            source_name: "test".into(),
            content: valid_uri.into(),
            fetched_at: Utc::now(),
        };
        let nodes = UnifiedParser.parse(&p1);
        assert_eq!(nodes.len(), 1);
        if let Protocol::Shadowsocks { password, .. } = &nodes[0].protocol {
            assert!(password.ends_with('='));
            assert!(!password.contains("%3D"));
        } else {
            panic!("expected Shadowsocks");
        }

        // Invalid SS2022 key (not valid 32-byte base64) must be rejected at parse time
        let bad_uri = "ss://2022-blake3-chacha20-poly1305:not_valid_base64!!!@47.254.167.157:443#SS2022_BAD";
        let p2 = RawPayload {
            source_name: "test".into(),
            content: bad_uri.into(),
            fetched_at: Utc::now(),
        };
        assert_eq!(UnifiedParser.parse(&p2).len(), 0);
    }

    #[test]
    fn test_extract_clash_proxies_section_skips_rules() {
        let yaml = r#"port: 7890
dns:
  enable: true
proxies:
  - name: "SG-01"
    type: trojan
    server: example.org
    port: 443
    password: secret
proxy-groups:
  - name: Auto
    type: select
rules:
  - DOMAIN-SUFFIX,google.com,Auto
"#;
        let section = extract_clash_proxies_section(yaml).expect("should slice proxies section");
        assert!(section.starts_with("proxies:"));
        assert!(section.contains("SG-01"));
        assert!(!section.contains("proxy-groups:"));
        assert!(!section.contains("DOMAIN-SUFFIX"));

        let payload = RawPayload {
            source_name: "clash-slice".into(),
            content: yaml.into(),
            fetched_at: Utc::now(),
        };
        let dedup = Deduplicator::new();
        let mut out = Vec::new();
        let raw = UnifiedParser.parse_into_dedup(&payload, &dedup, &mut out);
        assert_eq!(raw, 1);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "SG-01");
    }

    #[test]
    fn test_parse_into_dedup_drops_duplicates_inline() {
        let raw = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&sni=apple.com&pbk=abc#NodeA\n\
                   vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&sni=apple.com&pbk=abc#NodeB\n\
                   vless://22222222-2222-2222-2222-222222222222@5.6.7.8:443?security=reality&sni=apple.com&pbk=abc#NodeC";
        let payload = RawPayload {
            source_name: "dedup-test".into(),
            content: raw.into(),
            fetched_at: Utc::now(),
        };
        let dedup = Deduplicator::new();
        let mut out = Vec::new();
        let raw_cnt = UnifiedParser.parse_into_dedup(&payload, &dedup, &mut out);
        assert_eq!(raw_cnt, 3);
        assert_eq!(out.len(), 2);
    }
}
