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

pub struct UnifiedParser;

impl Parser for UnifiedParser {
    fn parse(&self, payload: &RawPayload) -> Vec<NodeIR> {
        let mut nodes = Vec::new();
        let text = payload.content.trim();

        // 1. 直接按行解析明文 URI（vmess/vless/trojan/ss/hy2/tuic）
        for line in text.lines() {
            if let Some(node) = uri::parse_uri(line, &payload.source_name) {
                nodes.push(node);
            }
        }

        // 2. 若明文 URI 为空，尝试识别 Clash YAML（proxies: [...]）
        if nodes.is_empty() && text.contains("proxies:") {
            nodes.extend(parse_clash_yaml(text, &payload.source_name));
        }

        // 3. 若仍为空，尝试 Base64 解码后再按行解析 URI
        if nodes.is_empty() {
            if let Some(decoded) = uri::decode_base64_flex(text) {
                for line in decoded.lines() {
                    if let Some(node) = uri::parse_uri(line, &payload.source_name) {
                        nodes.push(node);
                    }
                }
            }
        }

        nodes.into_iter().filter(|n| is_public_server(&n.server)).collect()
    }
}

/// 解析 Clash / Clash Meta YAML 中的 proxies 节点列表
fn parse_clash_yaml(yaml_text: &str, source: &str) -> Vec<NodeIR> {
    let Ok(doc) = serde_yaml::from_str::<Value>(yaml_text) else {
        return Vec::new();
    };
    let Some(proxies) = doc.get("proxies").and_then(|v| v.as_sequence()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for p in proxies {
        if let Some(node) = parse_clash_proxy_item(p, source) {
            out.push(node);
        }
    }
    out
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
            up_mbps: None,
            down_mbps: None,
        },
        "tuic" => Protocol::Tuic {
            uuid: str_field(p, "uuid")?.to_string(),
            password: str_field(p, "password").unwrap_or_default().to_string(),
            congestion_control: str_field(p, "congestion-controller").map(str::to_string),
            udp_relay_mode: str_field(p, "udp-relay-mode").map(str::to_string),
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
    fn test_ss2022_percent_decode_and_validation() {
        // 32-byte key base64 ends with '=' which is often percent-encoded as '%3D'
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
}
