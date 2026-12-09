//! U2: v2ray 系分享链接反向编码器（vmess / vless / ss / trojan / hysteria2 / tuic）。
//!
//! 与 `pf_parser::uri::parse_uri` 构成 roundtrip 闭环：encode(parse(uri)) 在
//! 协议字段可表达的范围内保持语义一致。输出格式对齐主流客户端
//! （v2rayN / v2rayNG / Clash Verge / sing-box / Shadowrocket）的导入约定：
//!
//! - vmess: v2rayN JSON + 标准 Base64（含 padding）
//! - vless: `encryption=none&[flow]&security&[pbk&sid]&sni&[allowInsecure]&[fp]&[alpn]&type...`
//! - ss:    SIP002 变体——`base64(method:password)@server:port`（含 padding）
//! - trojan / hysteria2: 密码按 userinfo 集转义（保留 `-._~` 与字母数字）
//! - tuic:  `uuid:password@server:port`（裸格式）
//! - 片段（#备注）按 FRAG 集转义（保留 `()+-._@|~` 与空格，非 ASCII 全转义）

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use pf_core::{CheckedNode, NodeIR, Protocol, TlsConfig, TransportConfig};
use serde_json::{json, Map, Value};

/// 分享链接片段（#备注）转义集：仅保留字母数字与 `()+-._@|~` 和空格
const FRAG: &AsciiSet = &CONTROLS
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'*')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'}');

/// userinfo（密码）转义集：仅保留 RFC3986 unreserved（字母数字与 `-._~`）
const USERINFO: &AsciiSet = &CONTROLS
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b' ')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

fn frag(s: &str) -> String {
    utf8_percent_encode(s, FRAG).to_string()
}

fn userinfo(s: &str) -> String {
    utf8_percent_encode(s, USERINFO).to_string()
}

/// 查询参数值转义（与片段同集：`,` `/` `=` `?` 等结构性字符必须转义）
fn qval(s: &str) -> String {
    utf8_percent_encode(s, FRAG).to_string()
}

/// 单个节点 → v2ray 系分享链接；协议不支持时返回 None。
pub fn share_uri(node: &NodeIR) -> Option<String> {
    let frag_part = frag(&node.name);
    match &node.protocol {
        Protocol::Shadowsocks { method, password, .. } => Some(format!(
            "ss://{}@{}:{}#{}",
            STANDARD.encode(format!("{method}:{password}")),
            node.server,
            node.port,
            frag_part
        )),
        Protocol::Vmess { uuid, alter_id, security } => {
            let (net, host, path) = transport_fields(node.transport.as_ref());
            let (tls, sni) = match &node.tls {
                Some(t) if t.enabled => ("tls".to_string(), t.sni.clone().unwrap_or_default()),
                _ => (String::new(), String::new()),
            };
            // v2rayN 标准 JSON（键序由 serde_json BTreeMap 决定，稳定输出）
            let obj = json!({
                "v": "2",
                "ps": node.name,
                "add": node.server,
                "port": node.port,
                "id": uuid,
                "aid": alter_id,
                "scy": security,
                "net": net,
                "type": "none",
                "host": host,
                "path": path,
                "tls": tls,
                "sni": sni,
                "alpn": "",
                "fp": "",
            });
            Some(format!("vmess://{}", STANDARD.encode(obj.to_string())))
        }
        Protocol::Vless { uuid, flow, encryption } => {
            let mut q: Vec<String> = vec![format!(
                "encryption={}",
                encryption.clone().unwrap_or_else(|| "none".into())
            )];
            if let Some(f) = flow {
                if !f.is_empty() {
                    q.push(format!("flow={}", qval(f)));
                }
            }
            if let Some(tls) = &node.tls {
                if tls.enabled {
                    let reality = tls.reality.as_ref().filter(|r| !r.public_key.is_empty());
                    if let Some(r) = reality {
                        q.push("security=reality".to_string());
                        q.push(format!("pbk={}", qval(&r.public_key)));
                        if let Some(sid) = &r.short_id {
                            if !sid.is_empty() {
                                q.push(format!("sid={}", qval(sid)));
                            }
                        }
                    } else {
                        q.push("security=tls".to_string());
                    }
                    if let Some(sni) = &tls.sni {
                        if !sni.is_empty() {
                            q.push(format!("sni={}", qval(sni)));
                        }
                    }
                    if tls.insecure {
                        q.push("allowInsecure=1".to_string());
                    }
                    if let Some(fp) = &tls.fingerprint {
                        if !fp.is_empty() {
                            q.push(format!("fp={}", qval(fp)));
                        }
                    }
                    if !tls.alpn.is_empty() {
                        let joined = tls.alpn.join(",");
                        q.push(format!("alpn={}", qval(&joined)));
                    }
                }
            }
            match node.transport.as_ref() {
                Some(TransportConfig::Ws { path, headers }) => {
                    q.push("type=ws".to_string());
                    if let Some(host) = headers.get("Host") {
                        if !host.is_empty() {
                            q.push(format!("host={}", qval(host)));
                        }
                    }
                    q.push(format!("path={}", qval(path)));
                }
                Some(TransportConfig::Grpc { service_name }) => {
                    q.push("type=grpc".to_string());
                    q.push(format!("serviceName={}", qval(service_name)));
                }
                Some(TransportConfig::HttpUpgrade { path, host }) => {
                    q.push("type=httpupgrade".to_string());
                    if let Some(h) = host {
                        if !h.is_empty() {
                            q.push(format!("host={}", qval(h)));
                        }
                    }
                    q.push(format!("path={}", qval(path)));
                }
                Some(TransportConfig::H2 { path, host }) => {
                    q.push("type=h2".to_string());
                    if !host.is_empty() {
                        let joined = host.join(",");
                        q.push(format!("host={}", qval(&joined)));
                    }
                    q.push(format!("path={}", qval(path)));
                }
                None => {}
            }
            Some(format!(
                "vless://{uuid}@{}:{}?{}#{}",
                node.server,
                node.port,
                q.join("&"),
                frag_part
            ))
        }
        Protocol::Trojan { password } => {
            let mut q: Vec<String> = Vec::new();
            if let Some(tls) = &node.tls {
                if let Some(sni) = &tls.sni {
                    if !sni.is_empty() {
                        q.push(format!("sni={}", qval(sni)));
                    }
                }
                if let Some(fp) = &tls.fingerprint {
                    if !fp.is_empty() {
                        q.push(format!("fp={}", qval(fp)));
                    }
                }
                if !tls.alpn.is_empty() {
                    q.push(format!("alpn={}", qval(&tls.alpn.join(","))));
                }
                if tls.insecure {
                    q.push("allowInsecure=1".to_string());
                }
            }
            match node.transport.as_ref() {
                Some(TransportConfig::Ws { path, headers }) => {
                    q.push("type=ws".to_string());
                    if let Some(host) = headers.get("Host") {
                        if !host.is_empty() {
                            q.push(format!("host={}", qval(host)));
                        }
                    }
                    q.push(format!("path={}", qval(path)));
                }
                Some(TransportConfig::Grpc { service_name }) => {
                    q.push("type=grpc".to_string());
                    q.push(format!("serviceName={}", qval(service_name)));
                }
                Some(TransportConfig::HttpUpgrade { path, host }) => {
                    q.push("type=httpupgrade".to_string());
                    if let Some(h) = host {
                        if !h.is_empty() {
                            q.push(format!("host={}", qval(h)));
                        }
                    }
                    q.push(format!("path={}", qval(path)));
                }
                Some(TransportConfig::H2 { path, host }) => {
                    q.push("type=h2".to_string());
                    if !host.is_empty() {
                        q.push(format!("host={}", qval(&host.join(","))));
                    }
                    q.push(format!("path={}", qval(path)));
                }
                None => {}
            }
            let query = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Some(format!(
                "trojan://{}@{}:{}{}#{}",
                userinfo(password),
                node.server,
                node.port,
                query,
                frag_part
            ))
        }
        Protocol::Hysteria2 {
            password,
            obfs,
            obfs_password,
            ports,
            ..
        } => {
            let mut q: Vec<String> = Vec::new();
            if let Some(tls) = &node.tls {
                if let Some(sni) = &tls.sni {
                    if !sni.is_empty() {
                        q.push(format!("sni={}", qval(sni)));
                    }
                }
                if !tls.alpn.is_empty() {
                    q.push(format!("alpn={}", qval(&tls.alpn.join(","))));
                }
                if tls.insecure {
                    q.push("insecure=1".to_string());
                }
            }
            if let Some(o) = obfs {
                if !o.is_empty() {
                    q.push(format!("obfs={}", qval(o)));
                }
            }
            if let Some(op) = obfs_password {
                if !op.is_empty() {
                    q.push(format!("obfs-password={}", qval(op)));
                }
            }
            let query = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            let authority = match ports.as_deref().filter(|p| !p.is_empty()) {
                Some(p) => format!("{}:{},{}", node.server, node.port, p),
                None => format!("{}:{}", node.server, node.port),
            };
            Some(format!(
                "hysteria2://{}@{}{}#{}",
                userinfo(password),
                authority,
                query,
                frag_part
            ))
        }
        Protocol::Tuic { uuid, password, congestion_control, udp_relay_mode } => {
            let mut q: Vec<String> = Vec::new();
            if let Some(cc) = congestion_control {
                if !cc.is_empty() {
                    q.push(format!("congestion_control={}", qval(cc)));
                }
            }
            if let Some(ur) = udp_relay_mode {
                if !ur.is_empty() {
                    q.push(format!("udp_relay_mode={}", qval(ur)));
                }
            }
            if let Some(tls) = &node.tls {
                if let Some(sni) = &tls.sni {
                    if !sni.is_empty() {
                        q.push(format!("sni={}", qval(sni)));
                    }
                }
                if !tls.alpn.is_empty() {
                    let joined = tls.alpn.join(",");
                    q.push(format!("alpn={}", qval(&joined)));
                }
                if tls.insecure {
                    q.push("allow_insecure=1".to_string());
                }
            }
            let query = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Some(format!(
                "tuic://{}:{}@{}:{}{}#{}",
                userinfo(uuid),
                userinfo(password),
                node.server,
                node.port,
                query,
                frag_part
            ))
        }
        Protocol::Socks5 { username, password } => {
            let userinfo_part = match (username.as_deref(), password.as_deref()) {
                (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => {
                    format!("{}:{}@", userinfo(u), userinfo(p))
                }
                (Some(u), _) if !u.is_empty() => format!("{}@", userinfo(u)),
                _ => String::new(),
            };
            Some(format!(
                "socks5://{}{}:{}#{}",
                userinfo_part,
                node.server,
                node.port,
                frag_part
            ))
        }
    }
}

/// vmess JSON 的 net / host / path 三元组
fn transport_fields(transport: Option<&TransportConfig>) -> (String, String, String) {
    match transport {
        Some(TransportConfig::Ws { path, headers }) => (
            "ws".to_string(),
            headers.get("Host").cloned().unwrap_or_default(),
            path.clone(),
        ),
        Some(TransportConfig::Grpc { service_name }) => {
            ("grpc".to_string(), String::new(), service_name.clone())
        }
        Some(TransportConfig::HttpUpgrade { path, host }) => (
            "httpupgrade".to_string(),
            host.clone().unwrap_or_default(),
            path.clone(),
        ),
        Some(TransportConfig::H2 { path, host }) => (
            "h2".to_string(),
            host.join(","),
            path.clone(),
        ),
        None => ("tcp".to_string(), String::new(), String::new()),
    }
}

/// 节点列表 → 分享链接列表（与输入同序；协议异常处置为 None 占位）。
pub fn share_uris(nodes: &[CheckedNode]) -> Vec<Option<String>> {
    nodes
        .iter()
        .map(|c| share_uri(&c.node))
        .collect()
}

#[allow(dead_code)]
fn _unused(_: &TlsConfig, _: &Value, _: &Map<String, Value>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_parser::uri::parse_uri;
    use std::sync::Arc;

    fn roundtrip(uri: &str) -> (String, String) {
        let node = parse_uri(uri, "test").expect("parse failed");
        let encoded = share_uri(&node).expect("encode failed");
        let reparsed = parse_uri(&encoded, "test2").expect("re-parse failed");
        (encoded, reparsed.name)
    }

    #[test]
    fn vmess_ws_tls_chinese_remark() {
        let vm = serde_json::json!({
            "v": "2", "ps": "中文备注|🚀vmess", "add": "vmess.example.com", "port": "443",
            "id": "11111111-2222-3333-4444-555555555555", "aid": "0", "scy": "auto",
            "net": "ws", "host": "cdn.example.com", "path": "/ws",
            "tls": "tls", "sni": "sni.example.com"
        });
        let uri = format!("vmess://{}", STANDARD.encode(vm.to_string()));
        let (encoded, name) = roundtrip(&uri);
        assert!(encoded.starts_with("vmess://"));
        assert_eq!(name, "中文备注|🚀vmess");
        // 二次解析的语义等价：host/path/net/tls 保持
        let node2 = parse_uri(&encoded, "t").unwrap();
        assert!(matches!(node2.transport, Some(TransportConfig::Ws { .. })));
        assert!(node2.tls.as_ref().unwrap().enabled);
        assert_eq!(node2.port, 443);
    }

    #[test]
    fn vless_reality_grpc_flow() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@reality.example.com:443?encryption=none&security=reality&pbk=pUxX-pBK0S3sJ5LW-6B0s&sid=abcd1234&sni=real.example.com&fp=chrome&flow=xtls-rprx-vision&type=grpc&serviceName=grpc-svc#%E7%8E%B0%E5%AE%9E%E6%B5%8B%E8%AF%95";
        let (encoded, name) = roundtrip(uri);
        assert!(encoded.contains("flow=xtls-rprx-vision"));
        assert!(encoded.contains("security=reality"));
        assert!(encoded.contains("pbk=pUxX-pBK0S3sJ5LW-6B0s"));
        assert!(encoded.contains("sid=abcd1234"));
        assert!(encoded.contains("type=grpc&serviceName=grpc-svc"));
        assert_eq!(name, "现实测试");
    }

    #[test]
    fn vless_tls_ws_alpn_path() {
        let uri = "vless://99999999-0000-1111-2222-333333333333@tls-ws.example.com:8443?encryption=none&security=tls&sni=tls.example.com&alpn=h2,http%2F1.1&fp=firefox&type=ws&path=%2Fws%3Fed%3D2048&host=ws.example.com#tls-ws";
        let (encoded, _) = roundtrip(uri);
        assert!(encoded.contains("alpn=h2%2Chttp%2F1.1"), "alpn 逗号需转义: {encoded}");
        assert!(encoded.contains("path=%2Fws%3Fed%3D2048"), "path 需转义: {encoded}");
        assert!(encoded.contains("host=ws.example.com"));
    }

    #[test]
    fn ss_special_password() {
        // method:password 全量 Base64（含 padding），密码含 @:/+&?
        let uri = "ss://YWVzLTI1Ni1nY206cEA6c3M6d29yZC8rJiY/Pw==@ss.example.com:8388#ss-pw";
        let (encoded, _) = roundtrip(uri);
        assert_eq!(
            encoded,
            "ss://YWVzLTI1Ni1nY206cEA6c3M6d29yZC8rJiY/Pw==@ss.example.com:8388#ss-pw"
        );
    }

    #[test]
    fn trojan_hy2_tuic_roundtrip() {
        let (t, _) = roundtrip(
            "trojan://p%40ss%3Aword%2F1%2B@tr.example.com:443?sni=tr.example.com&fp=safari&allowInsecure=1#tr",
        );
        assert_eq!(
            t,
            "trojan://p%40ss%3Aword%2F1%2B@tr.example.com:443?sni=tr.example.com&fp=safari&allowInsecure=1#tr"
        );
        let (h, _) = roundtrip(
            "hysteria2://hy2pass%40x@hy2.example.com:8443?obfs=salamander&obfs-password=obp123&sni=hy2.example.com&insecure=1#hy2",
        );
        assert!(h.starts_with("hysteria2://hy2pass%40x@hy2.example.com:8443?"));
        assert!(h.contains("obfs=salamander&obfs-password=obp123"));
        let (u, _) = roundtrip(
            "tuic://tuic-uuid-01:tuicpass@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com&allow_insecure=1#tuic",
        );
        assert!(u.starts_with("tuic://tuic-uuid-01:tuicpass@tuic.example.com:443?"));
        assert!(u.contains("congestion_control=bbr&udp_relay_mode=native"));
        assert!(u.contains("allow_insecure=1"));
    }

    #[test]
    fn hy2_port_hopping_and_socks5_roundtrip() {
        let (h, _) = roundtrip(
            "hysteria2://pw@example.com:443,20000-30000?sni=example.com#hy2-hop",
        );
        assert!(h.contains("example.com:443,20000-30000"), "port hopping kept: {h}");
        let (s, _) = roundtrip("socks5://user:pass@socks.example.com:1080#socks");
        assert!(s.starts_with("socks5://user:pass@socks.example.com:1080#socks"), "{s}");
    }

    #[test]
    fn trojan_ws_transport_roundtrip() {
        let (t, _) = roundtrip(
            "trojan://pw@example.com:443?type=ws&host=cdn.example.com&path=%2Fws&sni=example.com#tr-ws",
        );
        assert!(t.contains("type=ws"));
        assert!(t.contains("host=cdn.example.com"));
        assert!(t.contains("path=%2Fws"));
    }

    #[test]
    fn share_uris_aligned_with_nodes() {
        let nodes: Vec<CheckedNode> = [
            "ss://YWVzLTI1Ni1nY206cHc=@a.example.com:1#a",
            "trojan://pw@b.example.com:443#b",
        ]
        .iter()
        .filter_map(|u| parse_uri(u, "t"))
        .map(|n| CheckedNode::new(Arc::new(n)))
        .collect();
        let links = share_uris(&nodes);
        assert_eq!(links.len(), nodes.len());
        assert!(links.iter().all(|l| l.is_some()));
        let names: Vec<&str> = links
            .iter()
            .map(|l| l.as_ref().unwrap().rsplit('#').next().unwrap())
            .collect();
        assert_eq!(names, ["a", "b"]);
    }
}
