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

fn decode_fragment(url: &Url, fallback: &str) -> String {
    url.fragment()
        .map(|f| percent_decode_str(f).decode_utf8_lossy().into_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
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
    let uuid = url.username().to_string();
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
    let password = percent_decode_str(url.username()).decode_utf8_lossy().into_owned();
    let q = query_map(&url);

    let tls = Some(TlsConfig {
        enabled: true,
        sni: q.get("sni").or_else(|| q.get("peer")).cloned(),
        alpn: vec![],
        fingerprint: q.get("fp").cloned(),
        insecure: q.get("allowInsecure").map(|v| v == "1" || v == "true").unwrap_or(false),
        reality: None,
    });

    Some(NodeIR {
        fingerprint: [0u8; 32],
        name: decode_fragment(&url, &server),
        source: source.to_string(),
        server,
        port,
        protocol: Protocol::Trojan { password },
        tls,
        transport: None,
    })
}

fn parse_ss(line: &str, source: &str) -> Option<NodeIR> {
    let raw = line.strip_prefix("ss://")?;
    let (main_part, name) = match raw.split_once('#') {
        Some((m, f)) => (m, percent_decode_str(f).decode_utf8_lossy().into_owned()),
        None => (raw, String::new()),
    };

    let (method, password, server, port) = if let Some((user_info, host_port)) = main_part.split_once('@') {
        let host_port = host_port.split('?').next().unwrap_or(host_port);
        let (host, port_str) = host_port.rsplit_once(':')?;
        let decoded = decode_base64_flex(user_info).unwrap_or_else(|| user_info.to_string());
        let (m, p) = decoded.split_once(':')?;
        (m.to_string(), p.to_string(), host.trim_matches(&['[', ']'][..]).to_string(), port_str.parse().ok()?)
    } else {
        let decoded = decode_base64_flex(main_part)?;
        let (creds, host_port) = decoded.rsplit_once('@')?;
        let (m, p) = creds.split_once(':')?;
        let (host, port_str) = host_port.rsplit_once(':')?;
        (m.to_string(), p.to_string(), host.to_string(), port_str.parse().ok()?)
    };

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
    let normalized = if line.starts_with("hy2://") {
        line.replacen("hy2://", "hysteria2://", 1)
    } else {
        line.to_string()
    };
    let url = Url::parse(&normalized).ok()?;
    let server = url.host_str()?.to_string();
    let port = url.port().unwrap_or(443);
    let password = percent_decode_str(url.username()).decode_utf8_lossy().into_owned();
    let q = query_map(&url);

    Some(NodeIR {
        fingerprint: [0u8; 32],
        name: decode_fragment(&url, &server),
        source: source.to_string(),
        server,
        port,
        protocol: Protocol::Hysteria2 {
            password,
            obfs: q.get("obfs").cloned(),
            obfs_password: q.get("obfs-password").cloned(),
            up_mbps: None,
            down_mbps: None,
        },
        tls: Some(TlsConfig {
            enabled: true,
            sni: q.get("sni").cloned(),
            alpn: vec![],
            fingerprint: None,
            insecure: q.get("insecure").map(|v| v == "1" || v == "true").unwrap_or(false),
            reality: None,
        }),
        transport: None,
    })
}

fn parse_tuic(line: &str, source: &str) -> Option<NodeIR> {
    let url = Url::parse(line).ok()?;
    let server = url.host_str()?.to_string();
    let port = url.port().unwrap_or(443);
    let uuid = url.username().to_string();
    let password = url.password().unwrap_or_default().to_string();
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
