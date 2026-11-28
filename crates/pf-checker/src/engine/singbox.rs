use pf_core::{
    CheckedNode, CoreError, CoreResult, NodeIR, Protocol, TlsConfig, TransportConfig,
};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::net::TcpListener;
use std::process::Stdio;
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};
use tracing::{debug, warn};

/// 单批次 sing-box Sidecar 进程管理器
/// 仅将通过参数校验的合法节点编译入批次配置，避免单个畸形免费节点导致整批 sing-box 启动失败
pub struct SingBoxBatchEngine {
    child: Child,
    _config_file: NamedTempFile,
    /// 与输入 nodes 等长：Some(port) 表示该节点已挂载到本地 SOCKS5 端口，None 表示该节点参数非法已跳过
    ports: Vec<Option<u16>>,
}

impl SingBoxBatchEngine {
    /// 启动当前批次的 sing-box 子进程，并等待本地代理端口就绪
    pub async fn spawn(singbox_bin: &str, nodes: &[CheckedNode]) -> CoreResult<Self> {
        if nodes.is_empty() {
            return Err(CoreError::Checker(
                "cannot spawn sing-box with empty batch".into(),
            ));
        }

        // 1. 先筛选出可安全编译为 sing-box outbound 的节点
        let mut valid_outbounds: Vec<(usize, Value)> = Vec::with_capacity(nodes.len());
        for (idx, item) in nodes.iter().enumerate() {
            let tag = format!("out-{idx}");
            if let Some(outbound) = try_node_to_singbox_outbound(&item.node, &tag) {
                valid_outbounds.push((idx, outbound));
            }
        }

        if valid_outbounds.is_empty() {
            return Err(CoreError::Checker(
                "no valid sing-box outbounds in batch after sanitization".into(),
            ));
        }

        let allocated = allocate_ephemeral_ports(valid_outbounds.len())?;
        let mut ports = vec![None; nodes.len()];
        let mut inbounds = Vec::with_capacity(valid_outbounds.len());
        let mut outbounds = Vec::with_capacity(valid_outbounds.len() + 1);
        let mut rules = Vec::with_capacity(valid_outbounds.len());

        for ((orig_idx, outbound), port) in valid_outbounds.into_iter().zip(allocated.iter().copied()) {
            ports[orig_idx] = Some(port);
            let in_tag = format!("in-{orig_idx}");
            let out_tag = format!("out-{orig_idx}");

            inbounds.push(json!({
                "type": "socks",
                "tag": in_tag,
                "listen": "127.0.0.1",
                "listen_port": port,
            }));
            outbounds.push(outbound);
            rules.push(json!({
                "inbound": [in_tag],
                "outbound": out_tag,
            }));
        }

        outbounds.push(json!({
            "type": "direct",
            "tag": "direct"
        }));

        let config_json = json!({
            "log": { "level": "error" },
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": {
                "rules": rules,
                "final": "direct"
            }
        });

        let mut temp = NamedTempFile::new()?;
        serde_json::to_writer(&mut temp, &config_json)
            .map_err(|e| CoreError::Checker(format!("serialize sing-box config failed: {e}")))?;
        temp.flush()?;

        let config_path = temp.path().to_path_buf();
        let probe_port = allocated[0];
        debug!(
            valid_nodes = allocated.len(),
            total_batch = nodes.len(),
            config = %config_path.display(),
            "spawning sing-box batch sidecar"
        );

        let mut child = Command::new(singbox_bin)
            .arg("run")
            .arg("-c")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                CoreError::Checker(format!("failed to spawn '{singbox_bin}': {e}"))
            })?;

        // 等待监听端口就绪，若进程提前退出则读取 stderr 给出精确原因
        for attempt in 0..30 {
            if let Ok(Some(status)) = child.try_wait() {
                let mut err_buf = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_string(&mut err_buf).await;
                }
                let snippet: String = err_buf.lines().take(5).collect::<Vec<_>>().join(" | ");
                return Err(CoreError::Checker(format!(
                    "sing-box exited early ({status}): {snippet}"
                )));
            }

            if timeout(
                Duration::from_millis(150),
                TcpStream::connect(("127.0.0.1", probe_port)),
            )
            .await
            .is_ok_and(|r| r.is_ok())
            {
                return Ok(Self {
                    child,
                    _config_file: temp,
                    ports,
                });
            }
            sleep(Duration::from_millis(80 + attempt * 10)).await;
        }

        let _ = child.kill().await;
        let mut err_buf = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = timeout(Duration::from_millis(300), stderr.read_to_string(&mut err_buf)).await;
        }
        let snippet: String = err_buf.lines().take(5).collect::<Vec<_>>().join(" | ");
        Err(CoreError::Checker(format!(
            "sing-box failed to listen on 127.0.0.1:{probe_port} within startup window ({snippet})"
        )))
    }

    pub fn port_for(&self, idx: usize) -> Option<u16> {
        self.ports.get(idx).and_then(|p| *p)
    }

    pub fn build_client(&self, idx: usize, timeout_ms: u64) -> CoreResult<reqwest::Client> {
        let port = self.port_for(idx).ok_or_else(|| {
            CoreError::Checker(format!("node index {idx} skipped or out of bounds"))
        })?;
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))
            .map_err(|e| CoreError::Checker(format!("invalid socks5 proxy url: {e}")))?;

        reqwest::Client::builder()
            .proxy(proxy)
            .timeout(Duration::from_millis(timeout_ms))
            .pool_max_idle_per_host(2)
            .build()
            .map_err(|e| CoreError::Checker(format!("build reqwest client failed: {e}")))
    }

    pub async fn shutdown(mut self) {
        if let Err(e) = self.child.kill().await {
            warn!(error = %e, "failed to kill sing-box batch child");
        }
        let _ = self.child.wait().await;
    }
}

static NEXT_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(22000);

fn allocate_ephemeral_ports(count: usize) -> CoreResult<Vec<u16>> {
    let mut ports = Vec::with_capacity(count);
    let mut attempts = 0usize;
    while ports.len() < count && attempts < count * 20 + 1000 {
        attempts += 1;
        let cur = NEXT_PORT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = 22000 + (cur % 36000);
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", candidate)) {
            drop(listener);
            ports.push(candidate);
        }
    }
    if ports.len() < count {
        return Err(CoreError::Checker("failed to allocate non-overlapping local ports".into()));
    }
    Ok(ports)
}

fn is_valid_ss_method(m: &str) -> bool {
    matches!(
        m,
        "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
            | "none"
            | "aes-128-gcm"
            | "aes-192-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "xchacha20-ietf-poly1305"
            | "aes-128-ctr"
            | "aes-192-ctr"
            | "aes-256-ctr"
            | "aes-128-cfb"
            | "aes-192-cfb"
            | "aes-256-cfb"
            | "rc4-md5"
            | "chacha20-ietf"
            | "xchacha20"
    )
}

fn is_valid_uuid(u: &str) -> bool {
    let u = u.trim();
    u.len() == 36 && u.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// 严格校验并将 NodeIR 编译为合法的 sing-box outbound JSON；非法节点返回 None 以保护整批配置
pub fn try_node_to_singbox_outbound(node: &NodeIR, tag: &str) -> Option<Value> {
    let server = node.server.trim();
    if server.is_empty() || node.port == 0 {
        return None;
    }

    let mut map = Map::new();
    map.insert("tag".into(), Value::String(tag.to_string()));
    map.insert("server".into(), Value::String(server.to_string()));
    map.insert("server_port".into(), Value::Number(node.port.into()));

    match &node.protocol {
        Protocol::Shadowsocks {
            method, password, ..
        } => {
            let m = method.trim().to_lowercase();
            if !is_valid_ss_method(&m) || password.is_empty() {
                return None;
            }
            map.insert("type".into(), Value::String("shadowsocks".into()));
            map.insert("method".into(), Value::String(m));
            map.insert("password".into(), Value::String(password.clone()));
        }
        Protocol::Vmess {
            uuid,
            alter_id,
            security,
        } => {
            if !is_valid_uuid(uuid) {
                return None;
            }
            let sec = match security.trim().to_lowercase().as_str() {
                "auto" | "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305" => {
                    security.trim().to_lowercase()
                }
                "chacha20-ietf-poly1305" => "chacha20-poly1305".to_string(),
                _ => "auto".to_string(),
            };
            map.insert("type".into(), Value::String("vmess".into()));
            map.insert("uuid".into(), Value::String(uuid.trim().to_string()));
            map.insert("alter_id".into(), Value::Number((*alter_id).into()));
            map.insert("security".into(), Value::String(sec));
        }
        Protocol::Vless { uuid, flow, .. } => {
            if !is_valid_uuid(uuid) {
                return None;
            }
            map.insert("type".into(), Value::String("vless".into()));
            map.insert("uuid".into(), Value::String(uuid.trim().to_string()));
            if let Some(f) = flow {
                // sing-box 仅接受 xtls-rprx-vision
                if f.trim() == "xtls-rprx-vision" {
                    map.insert("flow".into(), Value::String("xtls-rprx-vision".into()));
                }
            }
        }
        Protocol::Trojan { password } => {
            if password.is_empty() {
                return None;
            }
            map.insert("type".into(), Value::String("trojan".into()));
            map.insert("password".into(), Value::String(password.clone()));
        }
        Protocol::Hysteria2 {
            password,
            obfs,
            obfs_password,
            up_mbps,
            down_mbps,
        } => {
            if password.is_empty() {
                return None;
            }
            map.insert("type".into(), Value::String("hysteria2".into()));
            map.insert("password".into(), Value::String(password.clone()));
            if let Some(o) = obfs {
                if o.eq_ignore_ascii_case("salamander") {
                    map.insert(
                        "obfs".into(),
                        json!({
                            "type": "salamander",
                            "password": obfs_password.clone().unwrap_or_default()
                        }),
                    );
                }
            }
            if let Some(up) = up_mbps.filter(|&v| v > 0) {
                map.insert("up_mbps".into(), Value::Number(up.into()));
            }
            if let Some(down) = down_mbps.filter(|&v| v > 0) {
                map.insert("down_mbps".into(), Value::Number(down.into()));
            }
        }
        Protocol::Tuic {
            uuid,
            password,
            congestion_control,
            udp_relay_mode,
        } => {
            if !is_valid_uuid(uuid) {
                return None;
            }
            map.insert("type".into(), Value::String("tuic".into()));
            map.insert("uuid".into(), Value::String(uuid.trim().to_string()));
            map.insert("password".into(), Value::String(password.clone()));
            if let Some(cc) = congestion_control {
                if matches!(cc.as_str(), "cubic" | "new_reno" | "bbr") {
                    map.insert("congestion_control".into(), Value::String(cc.clone()));
                }
            }
            if let Some(mode) = udp_relay_mode {
                if matches!(mode.as_str(), "native" | "quic") {
                    map.insert("udp_relay_mode".into(), Value::String(mode.clone()));
                }
            }
        }
    }

    if let Some(tls) = &node.tls {
        let tls_val = build_tls_json(tls)?;
        map.insert("tls".into(), tls_val);
    }

    if let Some(transport) = &node.transport {
        map.insert("transport".into(), build_transport_json(transport));
    }

    Some(Value::Object(map))
}

fn build_tls_json(tls: &TlsConfig) -> Option<Value> {
    let mut m = Map::new();
    m.insert("enabled".into(), Value::Bool(tls.enabled));
    if let Some(sni) = &tls.sni {
        if !sni.trim().is_empty() {
            m.insert("server_name".into(), Value::String(sni.trim().to_string()));
        }
    }
    if !tls.alpn.is_empty() {
        m.insert("alpn".into(), json!(tls.alpn));
    }
    m.insert("insecure".into(), Value::Bool(tls.insecure));

    let valid_fp = tls.fingerprint.as_deref().and_then(|fp| {
        let f = fp.trim().to_lowercase();
        if matches!(
            f.as_str(),
            "chrome" | "firefox" | "edge" | "safari" | "360" | "qq" | "ios" | "android" | "random" | "randomized"
        ) {
            Some(f)
        } else {
            None
        }
    });

    if let Some(reality) = &tls.reality {
        let pbk = reality.public_key.trim();
        if pbk.is_empty() {
            return None;
        }
        // sing-box Reality 必须启用 uTLS
        let fp = valid_fp.unwrap_or_else(|| "chrome".to_string());
        m.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
        m.insert(
            "reality".into(),
            json!({
                "enabled": true,
                "public_key": pbk,
                "short_id": reality.short_id.clone().unwrap_or_default()
            }),
        );
    } else if let Some(fp) = valid_fp {
        m.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
    }

    Some(Value::Object(m))
}

fn build_transport_json(transport: &TransportConfig) -> Value {
    match transport {
        TransportConfig::Ws { path, headers } => {
            let mut m = Map::new();
            m.insert("type".into(), Value::String("ws".into()));
            m.insert("path".into(), Value::String(if path.is_empty() { "/".into() } else { path.clone() }));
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
            if let Some(h) = host {
                m.insert("host".into(), Value::String(h.clone()));
            }
            Value::Object(m)
        }
        TransportConfig::H2 { path, host } => json!({
            "type": "http",
            "path": path,
            "host": host,
        }),
    }
}
