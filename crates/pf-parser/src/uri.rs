use crate::fingerprint::compute_fingerprint;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::percent_decode_str;
use pf_core::{NodeIR, Protocol, RealityConfig, TlsConfig, TransportConfig};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use url::Url;

pub fn decode_base64_flex(input: &str) -> Option<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&cleaned) {
            if let Ok(s) = String::from_utf8(bytes) {
                return Some(s);
            }
        }
    }
    None
}

fn pct_decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn decode_fragment(url: &Url, fallback: &str) -> String {
    url.fragment()
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), pct_decode(&v)))
        .collect()
}

/// 手工解析 query（用于 hysteria2 端口跳跃等无法用 Url 解析的非标 URL）
fn parse_query_pairs(query: &str) -> HashMap<String, String> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (pct_decode(k), pct_decode(v)))
        .collect()
}

fn split_host_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// 校验 SS-2022 密码的 Base64 合法性与密钥字节长度（支持 `:` 分隔的多用户 PSK）
pub fn is_valid_ss2022_password(method: &str, password: &str) -> bool {
    let expected_len = match method {
        "2022-blake3-aes-128-gcm" => 16,
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32,
        _ => return true, // 非 SS-2022 协议不做 Base64 密钥长度限制
    };
    if password.is_empty() {
        return false;
    }
    password.split(':').all(|part| {
        STANDARD
            .decode(part.trim())
            .map(|bytes| bytes.len() == expected_len)
            .unwrap_or(false)
    })
}

pub fn parse_uri(line: &str, source: &str) -> Option<NodeIR> {
    let owned = line.trim().replace("&amp;", "&");
    let line = owned.as_str();
    let mut node = if line.starts_with("vmess://") {
        parse_vmess(line, source)?
    } else if line.starts_with("vless://") {
        parse_vless(line, source)?
    } else if line.starts_with("trojan://") {
        parse_trojan(line, source)?
    } else if line.starts_with("ss://") {
        parse_ss(line, source)?
    } else if line.starts_with("hy2://") || line.starts_with("hysteria2://") {
        parse_hy2(line, source)?
    } else if line.starts_with("tuic://") {
        parse_tuic(line, source)?
    } else if line.starts_with("socks5://") {
        parse_socks5(line, source)?
    } else {
        return None;
    };

    node.fingerprint = compute_fingerprint(&node);
    Some(node)
}

#[derive(Deserialize)]
struct VmessJson {
    #[serde(default)]
    ps: String,
    add: String,
    port: serde_json::Value,
    id: String,
    #[serde(default)]
    aid: serde_json::Value,
    #[serde(default)]
    scy: String,
    #[serde(default)]
    net: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    tls: String,
    #[serde(default)]
    sni: String,
}

fn parse_vmess(line: &str, source: &str) -> Option<NodeIR> {
    let raw = line.strip_prefix("vmess://")?;
    let decoded = decode_base64_flex(raw)?;
    let v: VmessJson = serde_json::from_str(&decoded).ok()?;
    let port: u16 = match v.port {
        serde_json::Value::Number(n) => n.as_u64()? as u16,
        serde_json::Value::String(s) => s.parse().ok()?,
        _ => return None,
    };
    let alter_id: u16 = match v.aid {
        serde_json::Value::Number(n) => n.as_u64().unwrap_or(0) as u16,
        serde_json::Value::String(s) => s.parse().unwrap_or(0),
        _ => 0,
    };

    let tls = if v.tls == "tls" {
        Some(TlsConfig {
            enabled: true,
            sni: if !v.sni.is_empty() {
                Some(v.sni)
            } else if !v.host.is_empty() {
                Some(v.host.clone())
            } else {
                None
            },
            alpn: vec![],
            fingerprint: None,
            insecure: false,
            reality: None,
        })
    } else {
        None
    };

    let transport = match v.net.as_str() {
        "ws" => {
            let mut headers = BTreeMap::new();
            if !v.host.is_empty() {
                headers.insert("Host".to_string(), v.host);
            }
            Some(TransportConfig::Ws {
                path: if v.path.is_empty() { "/".to_string() } else { v.path },
                headers,
            })
        }
        "grpc" => Some(TransportConfig::Grpc {
            service_name: v.path,
        }),
        // Xray httpupgrade / h2（v2rayN 里 net=h2 时 host 为逗号分隔的多 host）
        "httpupgrade" | "upgrade" => {
            let host = v.host.trim();
            Some(TransportConfig::HttpUpgrade {
                path: if v.path.is_empty() { "/".to_string() } else { v.path },
                host: if host.is_empty() { None } else { Some(host.to_string()) },
            })
        }
        "h2" | "http" => Some(TransportConfig::H2 {
            path: if v.path.is_empty() { "/".to_string() } else { v.path },
            host: split_host_list(&v.host),
        }),
        _ => None,
    };

    Some(NodeIR {
        fingerprint: [0u8; 32],
        name: if v.ps.is_empty() { v.add.clone() } else { v.ps },
        source: source.to_string(),
        server: v.add,
        port,
        protocol: Protocol::Vmess {
            uuid: v.id,
            alter_id,
            security: if v.scy.is_empty() { "auto".to_string() } else { v.scy },
        },
        tls,
        transport,
    })
}

fn parse_vless(line: &str, source: &str) -> Option<NodeIR> {
    let url = Url::parse(line).ok()?;
    let server = url.host_str()?.to_string();
    let port = url.port().unwrap_or(443);
    let uuid = pct_decode(url.username());
    if uuid.is_empty() {
        return None;
    }
    let q = query_map(&url);

    let security = q.get("security").map(String::as_str).unwrap_or("none");
    let tls = if security == "tls" || security == "reality" {
        let reality = if security == "reality" {
            Some(RealityConfig {
                public_key: q.get("pbk").cloned().unwrap_or_default(),
                short_id: q.get("sid").cloned(),
            })
        } else {
            None
        };
        Some(TlsConfig {
            enabled: true,
            sni: q.get("sni").cloned(),
            alpn: q
                .get("alpn")
                .map(|a| a.split(',').map(|s| s.to_string()).collect())
                .unwrap_or_default(),
            fingerprint: q.get("fp").cloned(),
            insecure: q.get("allowInsecure").map(|v| v == "1" || v == "true").unwrap_or(false),
            reality,
        })
    } else {
        None
    };

    let transport = match q.get("type").map(String::as_str) {
        Some("ws") => {
            let mut headers = BTreeMap::new();
            if let Some(h) = q.get("host") {
                headers.insert("Host".to_string(), h.clone());
            }
            Some(TransportConfig::Ws {
                path: q.get("path").cloned().unwrap_or_else(|| "/".to_string()),
                headers,
            })
        }
        Some("grpc") => Some(TransportConfig::Grpc {
            service_name: q.get("serviceName").cloned().unwrap_or_default(),
        }),
        Some("httpupgrade") => Some(TransportConfig::HttpUpgrade {
            path: q.get("path").cloned().unwrap_or_else(|| "/".to_string()),
            host: q.get("host").cloned().filter(|h| !h.is_empty()),
        }),
        Some("h2") | Some("http") => Some(TransportConfig::H2 {
            path: q.get("path").cloned().unwrap_or_else(|| "/".to_string()),
            host: q
                .get("host")
                .map(|h| split_host_list(h))
                .unwrap_or_default(),
        }),
        _ => None,
    };

    Some(NodeIR {
        fingerprint: [0u8; 32],
        name: decode_fragment(&url, &server),
        source: source.to_string(),
        server,
        port,
        protocol: Protocol::Vless {
            uuid,
            flow: q.get("flow").cloned(),
            encryption: q.get("encryption").cloned(),
        },
        tls,
        transport,
    })
}

fn parse_trojan(line: &str, source: &str) -> Option<NodeIR> {
    let url = Url::parse(line).ok()?;
    let server = url.host_str()?.to_string();
    let port = url.port().unwrap_or(443);
    let password = pct_decode(url.username());
    let q = query_map(&url);

    let tls = Some(TlsConfig {
        enabled: true,
        sni: q.get("sni").or_else(|| q.get("peer")).cloned(),
        alpn: q
            .get("alpn")
            .map(|a| a.split(',').map(|s| s.to_string()).collect())
            .unwrap_or_default(),
        fingerprint: q.get("fp").cloned(),
        insecure: q
            .get("allowInsecure")
            .or_else(|| q.get("allow_insecure"))
            .map(|v| v == "1" || v == "true")
            .unwrap_or(false),
        reality: None,
    });

    // Trojan 传输层（ws / grpc / h2 / httpupgrade），与 v2rayN / Xray 约定一致
    let transport = match q.get("type").map(String::as_str) {
        Some("ws") => {
            let mut headers = BTreeMap::new();
            if let Some(h) = q.get("host") {
                headers.insert("Host".to_string(), h.clone());
            }
            Some(TransportConfig::Ws {
                path: q.get("path").cloned().unwrap_or_else(|| "/".to_string()),
                headers,
            })
        }
        Some("grpc") => Some(TransportConfig::Grpc {
            service_name: q.get("serviceName").cloned().unwrap_or_default(),
        }),
        Some("httpupgrade") => Some(TransportConfig::HttpUpgrade {
            path: q.get("path").cloned().unwrap_or_else(|| "/".to_string()),
            host: q.get("host").cloned().filter(|h| !h.is_empty()),
        }),
        Some("h2") | Some("http") => Some(TransportConfig::H2 {
            path: q.get("path").cloned().unwrap_or_else(|| "/".to_string()),
            host: q
                .get("host")
                .map(|h| split_host_list(h))
                .unwrap_or_default(),
        }),
        _ => None,
    };

    Some(NodeIR {
        fingerprint: [0u8; 32],
        name: decode_fragment(&url, &server),
        source: source.to_string(),
        server,
        port,
        protocol: Protocol::Trojan { password },
        tls,
        transport,
    })
}

fn parse_ss(line: &str, source: &str) -> Option<NodeIR> {
    let raw = line.strip_prefix("ss://")?;
    let (main_part, name) = match raw.split_once('#') {
        Some((m, f)) => (m, pct_decode(f)),
        None => (raw, String::new()),
    };

    let (method, password, server, port) = if let Some((user_info, host_port)) = main_part.split_once('@') {
        let host_port = host_port.split('?').next().unwrap_or(host_port);
        let (host, port_str) = host_port.rsplit_once(':')?;
        // 统一先 percent-decode（解决 SIP002 / SS-2022 密码中 %3D 未解码为 = 的问题）
        let decoded_ui = pct_decode(user_info);
        let creds = if decoded_ui.contains(':') {
            decoded_ui
        } else {
            decode_base64_flex(&decoded_ui).unwrap_or(decoded_ui)
        };
        let (m, p) = creds.split_once(':')?;
        (
            pct_decode(m).trim().to_lowercase(),
            pct_decode(p).trim().to_string(),
            host.trim_matches(&['[', ']'][..]).to_string(),
            port_str.parse().ok()?,
        )
    } else {
        let decoded = decode_base64_flex(&pct_decode(main_part))?;
        let (creds, host_port) = decoded.rsplit_once('@')?;
        let (m, p) = creds.split_once(':')?;
        let (host, port_str) = host_port.rsplit_once(':')?;
        (
            pct_decode(m).trim().to_lowercase(),
            pct_decode(p).trim().to_string(),
            host.trim_matches(&['[', ']'][..]).to_string(),
            port_str.parse().ok()?,
        )
    };

    // P0-1: 入库前对 SS-2022 密码执行 Base64 合法性与字节长度预校验，杜绝毒节点进入下游
    if !is_valid_ss2022_password(&method, &password) {
        return None;
    }

    Some(NodeIR {
        fingerprint: [0u8; 32],
        name: if name.is_empty() { server.clone() } else { name },
        source: source.to_string(),
        server,
        port,
        protocol: Protocol::Shadowsocks {
            method,
            password,
            plugin: None,
            plugin_opts: None,
        },
        tls: None,
        transport: None,
    })
}

fn parse_hy2(line: &str, source: &str) -> Option<NodeIR> {
    // hysteria2 支持非标 authority：`host:443,20000-30000`（端口跳跃），Url 无法解析，手工拆分
    let normalized = if line.starts_with("hy2://") {
        line.replacen("hy2://", "hysteria2://", 1)
    } else {
        line.to_string()
    };
    let (body, fragment) = match normalized.split_once('#') {
        Some((b, f)) => (b.to_string(), pct_decode(f)),
        None => (normalized.clone(), String::new()),
    };
    let (authority, query_str) = match body.split_once('?') {
        Some((a, q)) => (a.to_string(), q.to_string()),
        None => (body.clone(), String::new()),
    };
    let rest = authority.strip_prefix("hysteria2://")?;
    let (userinfo, hostport) = rest.rsplit_once('@')?;
    let password = pct_decode(userinfo);
    let (host_raw, port_spec) = hostport.rsplit_once(':')?;
    let server = host_raw.trim_matches(&['[', ']'][..]).to_string();
    let (port, ports) = match port_spec.split_once(',') {
        Some((p, rest_ports)) => {
            let rest_ports = rest_ports.trim().to_string();
            (
                p.parse().ok()?,
                if rest_ports.is_empty() {
                    None
                } else {
                    Some(rest_ports)
                },
            )
        }
        None => (port_spec.parse().ok()?, None),
    };
    let q = parse_query_pairs(&query_str);

    let insecure_key = q
        .get("insecure")
        .or_else(|| q.get("allowInsecure"))
        .or_else(|| q.get("allow_insecure"));
    Some(NodeIR {
        fingerprint: [0u8; 32],
        name: if fragment.is_empty() { server.clone() } else { fragment },
        source: source.to_string(),
        server,
        port,
        protocol: Protocol::Hysteria2 {
            password,
            obfs: q.get("obfs").cloned(),
            obfs_password: q.get("obfs-password").cloned(),
            up_mbps: None,
            down_mbps: None,
            ports,
        },
        tls: Some(TlsConfig {
            enabled: true,
            sni: q.get("sni").cloned(),
            alpn: q
                .get("alpn")
                .map(|a| a.split(',').map(|s| s.to_string()).collect())
                .unwrap_or_default(),
            fingerprint: None,
            insecure: insecure_key
                .map(|v| v == "1" || v == "true")
                .unwrap_or(false),
            reality: None,
        }),
        transport: None,
    })
}

fn parse_socks5(line: &str, source: &str) -> Option<NodeIR> {
    let url = Url::parse(line).ok()?;
    let server = url.host_str()?.to_string();
    let port = url.port()?;
    let username = pct_decode(url.username());
    let password = url.password().map(pct_decode).unwrap_or_default();
    Some(NodeIR {
        fingerprint: [0u8; 32],
        name: decode_fragment(&url, &server),
        source: source.to_string(),
        server,
        port,
        protocol: Protocol::Socks5 {
            username: if username.is_empty() { None } else { Some(username) },
            password: if password.is_empty() { None } else { Some(password) },
        },
        tls: None,
        transport: None,
    })
}

fn parse_tuic(line: &str, source: &str) -> Option<NodeIR> {
    let url = Url::parse(line).ok()?;
    let server = url.host_str()?.to_string();
    let port = url.port().unwrap_or(443);
    let uuid = pct_decode(url.username());
    let password = pct_decode(url.password().unwrap_or_default());
    let q = query_map(&url);

    Some(NodeIR {
        fingerprint: [0u8; 32],
        name: decode_fragment(&url, &server),
        source: source.to_string(),
        server,
        port,
        protocol: Protocol::Tuic {
            uuid,
            password,
            congestion_control: q.get("congestion_control").cloned(),
            udp_relay_mode: q.get("udp_relay_mode").cloned(),
        },
        tls: Some(TlsConfig {
            enabled: true,
            sni: q.get("sni").cloned(),
            alpn: q
                .get("alpn")
                .map(|a| a.split(',').map(|s| s.to_string()).collect())
                .unwrap_or_default(),
            fingerprint: None,
            insecure: q.get("allow_insecure").map(|v| v == "1" || v == "true").unwrap_or(false),
            reality: None,
        }),
        transport: None,
    })
}
