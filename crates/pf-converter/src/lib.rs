use base64::engine::general_purpose::STANDARD;
pub mod share;
use base64::Engine;
use chrono::Utc;
use minijinja::{context, Environment};
use pf_core::config::OutputProfile;
use pf_core::{
    CheckedNode, Converter, CoreError, CoreResult, Protocol, TransportConfig, UnlockFlags,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// 将 ISO 3166-1 两位国家代码转换为国旗 Emoji（参考 subs-check-pro/proxy/rename.go）
pub fn country_code_to_flag(code: &str) -> String {
    if code.eq_ignore_ascii_case("UN") {
        return "🌐".to_string();
    }
    let bytes = code.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1].is_ascii_alphabetic() {
        let c1 = (bytes[0].to_ascii_uppercase() - b'A') as u32 + 0x1F1E6;
        let c2 = (bytes[1].to_ascii_uppercase() - b'A') as u32 + 0x1F1E6;
        if let (Some(r1), Some(r2)) = (char::from_u32(c1), char::from_u32(c2)) {
            return format!("{r1}{r2}");
        }
    }
    "🌐".to_string()
}

/// 将 64 位解锁位图格式化为紧凑标签（如 "NF+GPT+CL+GM"）
pub fn format_unlock_tags(flags: UnlockFlags) -> String {
    let mut tags = Vec::new();
    if flags.contains(UnlockFlags::NETFLIX) {
        tags.push("NF");
    }
    if flags.contains(UnlockFlags::DISNEY_PLUS) {
        tags.push("D+");
    }
    if flags.contains(UnlockFlags::YOUTUBE_PREM) {
        tags.push("YT");
    }
    if flags.contains(UnlockFlags::TIKTOK) {
        tags.push("TT");
    }
    if flags.contains(UnlockFlags::OPENAI) {
        tags.push("GPT");
    }
    if flags.contains(UnlockFlags::CLAUDE) {
        tags.push("CL");
    }
    if flags.contains(UnlockFlags::GEMINI) {
        tags.push("GM");
    }
    if flags.contains(UnlockFlags::SPOTIFY) {
        tags.push("SP");
    }
    if flags.contains(UnlockFlags::PRIME_VIDEO) {
        tags.push("PV");
    }
    if flags.contains(UnlockFlags::HBO_MAX) {
        tags.push("HBO");
    }
    tags.join("/")
}

pub fn render_display_name(node: &CheckedNode, template: &str) -> String {
    let mut env = Environment::new();
    if env.add_template("name", template).is_err() {
        return node.node.name.clone();
    }
    let country = node.result.country_code.as_deref().unwrap_or("UN");
    let flag = country_code_to_flag(country);
    let speed = format!("{:.1}", node.result.download_mbps.unwrap_or(0.0));
    let latency = node
        .result
        .http_latency_ms
        .or(node.result.tcp_latency_ms)
        .unwrap_or(0);
    let unlocks = format_unlock_tags(node.result.unlocks);
    let ip_type = format!("{:?}", node.result.ip_type);
    // R2/R6: 历史通过轮数（稳定核）与验证数据年龄（分钟）作为命名模板变量
    let runs = node.result.success_runs.unwrap_or(0);
    let age_min = node
        .result
        .checked_at
        .map(|t| (Utc::now() - t).num_minutes().max(0))
        .unwrap_or(0);

    env.get_template("name")
        .and_then(|t| {
            t.render(context! {
                flag => flag,
                country => country,
                speed => speed,
                latency => latency,
                unlocks => unlocks,
                ip_type => ip_type,
                runs => runs,
                age_min => age_min,
                name => &node.node.name,
            })
        })
        .unwrap_or_else(|_| node.node.name.clone())
}

/// 生成全局唯一的节点名称（自动为重名节点追加 #2、#3，避免 Clash / Sing-box 报 duplicate name）
fn unique_name(
    item: &CheckedNode,
    profile: &OutputProfile,
    seen: &mut HashMap<String, usize>,
) -> String {
    let base = match &profile.rename_template {
        Some(tpl) => render_display_name(item, tpl),
        None => item
            .display_name
            .clone()
            .unwrap_or_else(|| item.node.name.clone()),
    };
    let clean = base.trim().replace('\n', " ");
    let base_name = if clean.is_empty() {
        format!("{}:{}", item.node.server, item.node.port)
    } else {
        clean
    };

    let counter = seen.entry(base_name.clone()).or_insert(0);
    *counter += 1;
    if *counter == 1 {
        base_name
    } else {
        format!("{base_name} #{}", *counter)
    }
}

pub struct ClashConverter;

/// R2: 历史验证通过轮数达到该阈值的节点进入「稳定核」分组
pub const STABLE_CORE_MIN_RUNS: i64 = 3;

impl Converter for ClashConverter {
    fn format_id(&self) -> &'static str {
        "clash"
    }

    fn convert(&self, nodes: &[CheckedNode], profile: &OutputProfile) -> CoreResult<String> {
        let limit = profile.max_nodes.unwrap_or(nodes.len());
        let mut proxies = Vec::new();
        let mut proxy_names = Vec::new();
        let mut seen_names = HashMap::new();

        // G4: 专项国置顶（对齐军火库会话 US 专项组）——命中国别的节点排最前，稳定排序不破坏其余次序
        let focus: std::collections::HashSet<String> = profile
            .focus_countries
            .as_ref()
            .map(|v| v.iter().map(|c| c.trim().to_uppercase()).filter(|c| !c.is_empty()).collect())
            .unwrap_or_default();
        let order: Vec<usize> = if focus.is_empty() {
            (0..nodes.len()).collect()
        } else {
            let mut idx: Vec<usize> = (0..nodes.len()).collect();
            idx.sort_by_key(|&i| {
                let cc = nodes[i]
                    .result
                    .country_code
                    .as_deref()
                    .unwrap_or("UN")
                    .to_uppercase();
                !focus.contains(&cc)
            });
            idx
        };

        for item in order.iter().map(|&i| &nodes[i]).take(limit) {
            let name = unique_name(item, profile, &mut seen_names);
            let mut map = Map::new();
            map.insert("name".into(), Value::String(name.clone()));
            map.insert("server".into(), Value::String(item.node.server.clone()));
            map.insert("port".into(), Value::Number(item.node.port.into()));

            match &item.node.protocol {
                Protocol::Shadowsocks {
                    method, password, ..
                } => {
                    map.insert("type".into(), Value::String("ss".into()));
                    map.insert("cipher".into(), Value::String(method.clone()));
                    map.insert("password".into(), Value::String(password.clone()));
                }
                Protocol::Vmess {
                    uuid,
                    alter_id,
                    security,
                } => {
                    map.insert("type".into(), Value::String("vmess".into()));
                    map.insert("uuid".into(), Value::String(uuid.clone()));
                    map.insert("alterId".into(), Value::Number((*alter_id).into()));
                    map.insert("cipher".into(), Value::String(security.clone()));
                }
                Protocol::Vless { uuid, flow, .. } => {
                    map.insert("type".into(), Value::String("vless".into()));
                    map.insert("uuid".into(), Value::String(uuid.clone()));
                    if let Some(f) = flow.as_deref().filter(|s| !s.is_empty()) {
                        map.insert("flow".into(), Value::String(f.to_string()));
                    }
                }
                Protocol::Trojan { password } => {
                    map.insert("type".into(), Value::String("trojan".into()));
                    map.insert("password".into(), Value::String(password.clone()));
                }
                Protocol::Hysteria2 {
                    password,
                    obfs,
                    obfs_password,
                    ports,
                    ..
                } => {
                    map.insert("type".into(), Value::String("hysteria2".into()));
                    map.insert("password".into(), Value::String(password.clone()));
                    if let Some(o) = obfs.as_deref().filter(|s| !s.is_empty()) {
                        map.insert("obfs".into(), Value::String(o.to_string()));
                    }
                    if let Some(op) = obfs_password.as_deref().filter(|s| !s.is_empty()) {
                        map.insert("obfs-password".into(), Value::String(op.to_string()));
                    }
                    if let Some(p) = ports.as_deref().filter(|s| !s.is_empty()) {
                        map.insert("ports".into(), Value::String(p.to_string()));
                    }
                }
                Protocol::Tuic {
                    uuid,
                    password,
                    congestion_control,
                    udp_relay_mode,
                    ..
                } => {
                    map.insert("type".into(), Value::String("tuic".into()));
                    map.insert("uuid".into(), Value::String(uuid.clone()));
                    map.insert("password".into(), Value::String(password.clone()));
                    if let Some(cc) = congestion_control.as_deref().filter(|s| !s.is_empty()) {
                        map.insert("congestion-controller".into(), Value::String(cc.to_string()));
                    }
                    if let Some(mode) = udp_relay_mode.as_deref().filter(|s| !s.is_empty()) {
                        map.insert("udp-relay-mode".into(), Value::String(mode.to_string()));
                    }
                }
                Protocol::Socks5 { username, password } => {
                    map.insert("type".into(), Value::String("socks5".into()));
                    if let Some(u) = username.as_deref().filter(|s| !s.is_empty()) {
                        map.insert("username".into(), Value::String(u.to_string()));
                    }
                    if let Some(p) = password.as_deref().filter(|s| !s.is_empty()) {
                        map.insert("password".into(), Value::String(p.to_string()));
                    }
                }
            }

            if let Some(tls) = &item.node.tls {
                map.insert("tls".into(), Value::Bool(tls.enabled));
                if let Some(sni) = tls.sni.as_deref().filter(|s| !s.is_empty()) {
                    map.insert("servername".into(), Value::String(sni.to_string()));
                }
                map.insert("skip-cert-verify".into(), Value::Bool(tls.insecure));
                if !tls.alpn.is_empty() {
                    map.insert("alpn".into(), json!(tls.alpn));
                }
                if let Some(fp) = tls.fingerprint.as_deref().filter(|s| !s.is_empty()) {
                    map.insert("client-fingerprint".into(), Value::String(fp.to_string()));
                }
                if let Some(reality) = &tls.reality {
                    if !reality.public_key.is_empty() {
                        let mut ro = Map::new();
                        ro.insert("public-key".into(), Value::String(reality.public_key.clone()));
                        if let Some(sid) = reality.short_id.as_deref().filter(|s| !s.is_empty()) {
                            ro.insert("short-id".into(), Value::String(sid.to_string()));
                        }
                        map.insert("reality-opts".into(), Value::Object(ro));
                    }
                }
            }

            if let Some(transport) = &item.node.transport {
                match transport {
                    TransportConfig::Ws { path, headers } => {
                        map.insert("network".into(), Value::String("ws".into()));
                        let mut ws = Map::new();
                        ws.insert("path".into(), Value::String(path.clone()));
                        if !headers.is_empty() {
                            ws.insert("headers".into(), json!(headers));
                        }
                        map.insert("ws-opts".into(), Value::Object(ws));
                    }
                    TransportConfig::Grpc { service_name } => {
                        map.insert("network".into(), Value::String("grpc".into()));
                        map.insert(
                            "grpc-opts".into(),
                            json!({ "grpc-service-name": service_name }),
                        );
                    }
                    TransportConfig::H2 { path, host } => {
                        map.insert("network".into(), Value::String("http".into()));
                        map.insert(
                            "http-opts".into(),
                            json!({ "path": [path], "host": host }),
                        );
                    }
                    TransportConfig::HttpUpgrade { path, host } => {
                        map.insert("network".into(), Value::String("httpupgrade".into()));
                        let mut opts = Map::new();
                        opts.insert("path".into(), Value::String(path.clone()));
                        if let Some(h) = host.as_deref().filter(|s| !s.is_empty()) {
                            opts.insert("host".into(), Value::String(h.to_string()));
                        }
                        map.insert("httpupgrade-opts".into(), Value::Object(opts));
                    }
                }
            }

            proxy_names.push(name);
            proxies.push(Value::Object(map));
        }

        // P2-11: 按国家/地区自动构建 Clash 分组 + 节点选择 + 自动选择 + 故障转移
        let mut by_country: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for (item, pname) in nodes.iter().take(limit).zip(proxy_names.iter()) {
            let cc = item
                .result
                .country_code
                .as_deref()
                .unwrap_or("UN")
                .to_uppercase();
            by_country.entry(cc).or_default().push(pname.clone());
        }

        // R2: 稳定核分组（历史验证通过 >= STABLE_CORE_MIN_RUNS 轮的节点单独成组，优先展示）
        let stable_names: Vec<String> = nodes
            .iter()
            .take(limit)
            .zip(proxy_names.iter())
            .filter(|(item, _)| item.result.success_runs.unwrap_or(0) >= STABLE_CORE_MIN_RUNS)
            .map(|(_, pname)| pname.clone())
            .collect();

        let all_proxies = if proxy_names.is_empty() {
            vec!["DIRECT".to_string()]
        } else {
            proxy_names
        };

        let mut country_group_names = Vec::new();
        let mut country_groups = Vec::new();
        for (cc, list) in by_country {
            if cc == "UN" || list.is_empty() {
                continue;
            }
            let gname = format!("{} {} 节点", country_code_to_flag(&cc), cc);
            country_group_names.push(gname.clone());
            country_groups.push((cc, json!({
                "name": gname,
                "type": "url-test",
                "proxies": list,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 50
            })));
        }
        // G4: 专项国分组紧随稳定核置顶展示
        if !focus.is_empty() {
            country_groups.sort_by_key(|(cc, _)| !focus.contains(cc));
            country_group_names = country_groups
                .iter()
                .map(|(_, g)| g["name"].as_str().unwrap_or_default().to_string())
                .collect();
        }

        let mut selector_items = vec![
            "♻️ 自动选择".to_string(),
            "🔯 故障转移".to_string(),
        ];
        if !stable_names.is_empty() {
            selector_items.push("⭐ 稳定核".to_string());
        }
        selector_items.extend(country_group_names);
        selector_items.push("DIRECT".to_string());

        let mut proxy_groups = vec![
            json!({
                "name": "🚀 节点选择",
                "type": "select",
                "proxies": selector_items
            }),
            json!({
                "name": "♻️ 自动选择",
                "type": "url-test",
                "proxies": all_proxies,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 50
            }),
            json!({
                "name": "🔯 故障转移",
                "type": "fallback",
                "proxies": all_proxies,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300
            }),
        ];
        if !stable_names.is_empty() {
            proxy_groups.push(json!({
                "name": "⭐ 稳定核",
                "type": "url-test",
                "proxies": stable_names,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 50
            }));
        }
        proxy_groups.extend(country_groups.into_iter().map(|(_, g)| g));

        let doc = json!({
            "mixed-port": 7890,
            "allow-lan": false,
            "mode": "rule",
            "proxies": proxies,
            "proxy-groups": proxy_groups,
            "rules": [
                "MATCH,🚀 节点选择"
            ]
        });

        serde_yaml::to_string(&doc).map_err(|e| CoreError::Convert {
            format: "clash".into(),
            message: e.to_string(),
        })
    }
}

/// Sing-box 原生 JSON 订阅转换器
pub struct SingBoxConverter;

impl Converter for SingBoxConverter {
    fn format_id(&self) -> &'static str {
        "singbox"
    }

    fn convert(&self, nodes: &[CheckedNode], profile: &OutputProfile) -> CoreResult<String> {
        let limit = profile.max_nodes.unwrap_or(nodes.len());
        let mut outbounds = Vec::new();
        let mut tags = Vec::new();
        let mut seen_names = HashMap::new();

        for item in nodes.iter().take(limit) {
            let tag = unique_name(item, profile, &mut seen_names);
            let mut m = Map::new();
            m.insert("tag".into(), Value::String(tag.clone()));
            m.insert("server".into(), Value::String(item.node.server.clone()));
            m.insert("server_port".into(), Value::Number(item.node.port.into()));

            match &item.node.protocol {
                Protocol::Shadowsocks {
                    method, password, ..
                } => {
                    m.insert("type".into(), Value::String("shadowsocks".into()));
                    m.insert("method".into(), Value::String(method.clone()));
                    m.insert("password".into(), Value::String(password.clone()));
                }
                Protocol::Vmess {
                    uuid,
                    alter_id,
                    security,
                } => {
                    m.insert("type".into(), Value::String("vmess".into()));
                    m.insert("uuid".into(), Value::String(uuid.clone()));
                    m.insert("alter_id".into(), Value::Number((*alter_id).into()));
                    m.insert("security".into(), Value::String(security.clone()));
                }
                Protocol::Vless { uuid, flow, .. } => {
                    m.insert("type".into(), Value::String("vless".into()));
                    m.insert("uuid".into(), Value::String(uuid.clone()));
                    if let Some(f) = flow.as_deref().filter(|s| !s.is_empty()) {
                        m.insert("flow".into(), Value::String(f.to_string()));
                    }
                }
                Protocol::Trojan { password } => {
                    m.insert("type".into(), Value::String("trojan".into()));
                    m.insert("password".into(), Value::String(password.clone()));
                }
                Protocol::Hysteria2 {
                    password,
                    obfs,
                    obfs_password,
                    up_mbps,
                    down_mbps,
                    ports,
                    ..
                } => {
                    m.insert("type".into(), Value::String("hysteria2".into()));
                    m.insert("password".into(), Value::String(password.clone()));
                    if let Some(o) = obfs.as_deref().filter(|s| !s.is_empty()) {
                        m.insert(
                            "obfs".into(),
                            json!({
                                "type": o,
                                "password": obfs_password.clone().unwrap_or_default()
                            }),
                        );
                    }
                    if let Some(p) = ports.as_deref().filter(|s| !s.is_empty()) {
                        m.insert(
                            "server_ports".into(),
                            Value::String(p.replace('-', ":")),
                        );
                    }
                    if let Some(up) = up_mbps.filter(|&v| v > 0) {
                        m.insert("up_mbps".into(), Value::Number(up.into()));
                    }
                    if let Some(down) = down_mbps.filter(|&v| v > 0) {
                        m.insert("down_mbps".into(), Value::Number(down.into()));
                    }
                }
                Protocol::Tuic {
                    uuid,
                    password,
                    congestion_control,
                    udp_relay_mode,
                } => {
                    m.insert("type".into(), Value::String("tuic".into()));
                    m.insert("uuid".into(), Value::String(uuid.clone()));
                    m.insert("password".into(), Value::String(password.clone()));
                    if let Some(cc) = congestion_control.as_deref().filter(|s| !s.is_empty()) {
                        m.insert("congestion_control".into(), Value::String(cc.to_string()));
                    }
                    if let Some(mode) = udp_relay_mode.as_deref().filter(|s| !s.is_empty()) {
                        m.insert("udp_relay_mode".into(), Value::String(mode.to_string()));
                    }
                }
                Protocol::Socks5 { username, password } => {
                    m.insert("type".into(), Value::String("socks".into()));
                    m.insert("version".into(), Value::String("5".into()));
                    if let Some(u) = username.as_deref().filter(|s| !s.is_empty()) {
                        m.insert("username".into(), Value::String(u.to_string()));
                    }
                    if let Some(p) = password.as_deref().filter(|s| !s.is_empty()) {
                        m.insert("password".into(), Value::String(p.to_string()));
                    }
                }
            }

            if let Some(tls) = &item.node.tls {
                let mut tm = Map::new();
                tm.insert("enabled".into(), Value::Bool(tls.enabled));
                if let Some(sni) = tls.sni.as_deref().filter(|s| !s.is_empty()) {
                    tm.insert("server_name".into(), Value::String(sni.to_string()));
                }
                if !tls.alpn.is_empty() {
                    tm.insert("alpn".into(), json!(tls.alpn));
                }
                tm.insert("insecure".into(), Value::Bool(tls.insecure));

                let valid_fp = tls.fingerprint.as_deref().and_then(|fp| {
                    let f = fp.trim().to_lowercase();
                    matches!(
                        f.as_str(),
                        "chrome" | "firefox" | "edge" | "safari" | "360" | "qq" | "ios" | "android" | "random" | "randomized"
                    )
                    .then_some(f)
                });

                if let Some(reality) = &tls.reality {
                    let pbk = reality.public_key.trim();
                    if !pbk.is_empty() {
                        let fp = valid_fp.unwrap_or_else(|| "chrome".to_string());
                        tm.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
                        tm.insert(
                            "reality".into(),
                            json!({
                                "enabled": true,
                                "public_key": pbk,
                                "short_id": reality.short_id.clone().unwrap_or_default()
                            }),
                        );
                    }
                } else if let Some(fp) = valid_fp {
                    tm.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
                }
                m.insert("tls".into(), Value::Object(tm));
            }

            if let Some(transport) = &item.node.transport {
                m.insert("transport".into(), singbox_transport(transport));
            }

            tags.push(tag);
            outbounds.push(Value::Object(m));
        }

        // R2: Sing-box 侧同样输出稳定核 urltest 组（历史通过 >= 3 轮）
        let stable_tags: Vec<String> = nodes
            .iter()
            .take(limit)
            .zip(tags.iter())
            .filter(|(item, _)| item.result.success_runs.unwrap_or(0) >= STABLE_CORE_MIN_RUNS)
            .map(|(_, tag)| tag.clone())
            .collect();

        let group_tags = if tags.is_empty() {
            vec!["direct".to_string()]
        } else {
            tags
        };

        let mut all_outbounds: Vec<Value> = Vec::new();
        if !stable_tags.is_empty() {
            all_outbounds.push(json!({
                "type": "urltest",
                "tag": "ProxyForge-Stable",
                "outbounds": stable_tags,
                "url": "http://www.gstatic.com/generate_204",
                "interval": "5m"
            }));
        }
        all_outbounds.push(json!({
            "type": "urltest",
            "tag": "ProxyForge-Auto",
            "outbounds": group_tags,
            "url": "http://www.gstatic.com/generate_204",
            "interval": "5m"
        }));
        all_outbounds.push(json!({ "type": "direct", "tag": "direct" }));
        all_outbounds.extend(outbounds);

        let doc = json!({
            "inbounds": [{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890 }],
            "outbounds": all_outbounds,
            "route": { "final": "ProxyForge-Auto" }
        });

        serde_json::to_string_pretty(&doc).map_err(|e| CoreError::Convert {
            format: "singbox".into(),
            message: e.to_string(),
        })
    }
}

/// 传输层 → sing-box transport JSON（与检测内核的构造保持一致）
fn singbox_transport(transport: &TransportConfig) -> Value {
    match transport {
        TransportConfig::Ws { path, headers } => {
            let mut m = Map::new();
            m.insert("type".into(), Value::String("ws".into()));
            m.insert(
                "path".into(),
                Value::String(if path.is_empty() { "/".into() } else { path.clone() }),
            );
            if !headers.is_empty() {
                m.insert("headers".into(), json!(headers));
            }
            Value::Object(m)
        }
        TransportConfig::Grpc { service_name } => json!({
            "type": "grpc",
            "service_name": service_name,
        }),
        TransportConfig::HttpUpgrade { path, host } => {
            let mut m = Map::new();
            m.insert("type".into(), Value::String("httpupgrade".into()));
            m.insert("path".into(), Value::String(path.clone()));
            if let Some(h) = host.as_deref().filter(|s| !s.is_empty()) {
                m.insert("host".into(), Value::String(h.to_string()));
            }
            Value::Object(m)
        }
        TransportConfig::H2 { path, host } => {
            let mut m = Map::new();
            m.insert("type".into(), Value::String("http".into()));
            m.insert("path".into(), Value::String(path.clone()));
            if !host.is_empty() {
                m.insert("host".into(), json!(host));
            }
            Value::Object(m)
        }
    }
}

/// 通用 Base64 URI 订阅转换器（兼容 v2rayN / Shadowrocket / Nekoray）
pub struct Base64Converter;

impl Converter for Base64Converter {
    fn format_id(&self) -> &'static str {
        "base64"
    }

    fn convert(&self, nodes: &[CheckedNode], profile: &OutputProfile) -> CoreResult<String> {
        let limit = profile.max_nodes.unwrap_or(nodes.len());
        let mut lines = Vec::new();
        let mut seen_names = HashMap::new();

        for item in nodes.iter().take(limit) {
            let name = unique_name(item, profile, &mut seen_names);
            // 统一走 share_uri 反向编码（完整保留传输层 / 端口跳跃 / 认证参数），
            // 再把 #备注 替换为渲染后的节点名，保证 v2rayN 导入名称可读。
            let mut node = (*item.node).clone();
            node.name = name.clone();
            let uri = share::share_uri(&node).unwrap_or_default();
            lines.push(uri);
        }

        Ok(STANDARD.encode(lines.join("\n")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_core::NodeIR;
    use std::sync::Arc;

    #[test]
    fn test_flag_and_unique_names() {
        assert_eq!(country_code_to_flag("US"), "🇺🇸");
        assert_eq!(country_code_to_flag("JP"), "🇯🇵");
        assert_eq!(country_code_to_flag("UN"), "🌐");
        assert_eq!(country_code_to_flag("???"), "🌐");

        let n1 = CheckedNode::new(Arc::new(NodeIR {
            fingerprint: [1u8; 32],
            name: "a".into(),
            source: "t".into(),
            server: "1.1.1.1".into(),
            port: 443,
            protocol: Protocol::Trojan { password: "p1".into() },
            tls: None,
            transport: None,
        }));
        let n2 = CheckedNode::new(Arc::new(NodeIR {
            fingerprint: [2u8; 32],
            name: "b".into(),
            source: "t".into(),
            server: "2.2.2.2".into(),
            port: 443,
            protocol: Protocol::Trojan { password: "p2".into() },
            tls: None,
            transport: None,
        }));
        let profile = OutputProfile {
            name: "clash".into(),
            format: "clash".into(),
            filename: "clash.yaml".into(),
            rename_template: Some("{{ flag }} {{ country }} | {{ speed }}Mbps | {{ latency }}ms".into()),
            max_nodes: None,
            focus_countries: None,
        };
        let yaml = ClashConverter.convert(&[n1, n2], &profile).unwrap();
        assert!(yaml.contains("UN | 0.0Mbps | 0ms #2"));
    }

    #[test]
    fn stable_core_group_and_template_vars() {
        let mut n = CheckedNode::new(Arc::new(NodeIR {
            fingerprint: [3u8; 32],
            name: "s".into(),
            source: "t".into(),
            server: "3.3.3.3".into(),
            port: 443,
            protocol: Protocol::Trojan {
                password: "p".into(),
            },
            tls: None,
            transport: None,
        }));
        n.result.success_runs = Some(5);
        n.result.country_code = Some("US".into());
        let profile = OutputProfile {
            name: "clash".into(),
            format: "clash".into(),
            filename: "clash.yaml".into(),
            rename_template: Some("{{ flag }} {{ country }} | 历{{ runs }}轮".into()),
            max_nodes: None,
            focus_countries: None,
        };
        let yaml = ClashConverter.convert(&[n.clone()], &profile).unwrap();
        assert!(yaml.contains("⭐ 稳定核"), "stable core group must be emitted");
        assert!(yaml.contains("历5轮"), "runs template var must render");

        let sb = SingBoxConverter.convert(&[n], &profile).unwrap();
        assert!(sb.contains("ProxyForge-Stable"));
    }

    #[test]
    fn focus_countries_pinned_first() {
        fn node(fp: u8, name: &str, cc: &str) -> CheckedNode {
            let mut n = CheckedNode::new(Arc::new(NodeIR {
                fingerprint: [fp; 32],
                name: name.into(),
                source: "t".into(),
                server: format!("1.2.3.{fp}"),
                port: 443,
                protocol: Protocol::Trojan { password: "p".into() },
                tls: None,
                transport: None,
            }));
            n.result.country_code = Some(cc.into());
            n
        }
        // 顺序：DE 在前 US 在后；focus US 后 US 应顶到最前
        let nodes = [node(1, "de1", "DE"), node(2, "us1", "US"), node(3, "de2", "DE")];
        let profile = OutputProfile {
            name: "clash".into(),
            format: "clash".into(),
            filename: "clash.yaml".into(),
            rename_template: None,
            max_nodes: None,
            focus_countries: Some(vec!["US".into()]),
        };
        let yaml = ClashConverter.convert(&nodes, &profile).unwrap();
        let us_pos = yaml.find("us1").unwrap();
        let de1_pos = yaml.find("de1").unwrap();
        assert!(us_pos < de1_pos, "US node must be pinned before DE nodes in proxies");
        let us_group = yaml.find("🇺🇸 US 节点").unwrap();
        let de_group = yaml.find("🇩🇪 DE 节点").unwrap();
        assert!(us_group < de_group, "US group must precede DE group");
    }
}
