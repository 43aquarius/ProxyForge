use pf_core::{CheckedNode, CoreError, CoreResult, NodeIR, Protocol, TlsConfig, TransportConfig};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::process::Stdio;
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};
use tracing::{debug, warn};

use crate::engine::singbox::SpawnError;

/// R1: mihomo (Clash Meta) 内核批次引擎。
/// 与 sing-box 引擎同构：每个节点独占一个本地 socks listener（`listeners[].proxy` 直接绑定），
/// 用于发布前第二内核复验——sing-box 验活但 mihomo 拒连的节点一律不发布。
pub struct MihomoBatchEngine {
    child: Child,
    _config_file: NamedTempFile,
    _workdir: tempfile::TempDir,
    ports: Vec<Option<u16>>,
}

impl MihomoBatchEngine {
    /// 启动当前批次的 mihomo 子进程（`mihomo -d <tmp> -f <config>`）。
    /// 与 sing-box 不同：mihomo 配置级失败不做单节点外科剔除，直接返回 Other 由调用方优雅降级。
    pub async fn spawn_checked(
        mihomo_bin: &str,
        nodes: &[CheckedNode],
    ) -> Result<Self, SpawnError> {
        if nodes.is_empty() {
            return Err(SpawnError::Other(CoreError::Checker(
                "cannot spawn mihomo with empty batch".into(),
            )));
        }

        let allocated = crate::engine::singbox::allocate_ephemeral_ports(nodes.len())
            .map_err(SpawnError::Other)?;
        let config_json = build_mihomo_config(nodes, &allocated);

        let proxies_len = config_json["proxies"].as_array().map(|a| a.len()).unwrap_or(0);
        if proxies_len == 0 {
            return Err(SpawnError::Other(CoreError::Checker(
                "no valid mihomo proxies in batch after sanitization".into(),
            )));
        }

        let mut ports = vec![None; nodes.len()];
        for (idx, p) in allocated.iter().enumerate() {
            if node_is_configurable(&nodes[idx].node) {
                ports[idx] = Some(*p);
            }
        }

        let workdir = tempfile::TempDir::new().map_err(|e| SpawnError::Other(e.into()))?;
        let mut temp = NamedTempFile::new().map_err(|e| SpawnError::Other(e.into()))?;
        serde_json::to_writer(&mut temp, &config_json)
            .map_err(|e| SpawnError::Other(CoreError::Checker(format!("serialize mihomo config failed: {e}"))))?;
        temp.flush().map_err(|e| SpawnError::Other(e.into()))?;

        let config_path = temp.path().to_path_buf();
        let probe_port = allocated[0];
        debug!(
            valid_nodes = proxies_len,
            total_batch = nodes.len(),
            config = %config_path.display(),
            "spawning mihomo batch kernel"
        );

        let mut child = Command::new(mihomo_bin)
            .arg("-d")
            .arg(workdir.path())
            .arg("-f")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                SpawnError::Other(CoreError::Checker(format!(
                    "failed to spawn '{mihomo_bin}': {e}"
                )))
            })?;

        for attempt in 0..40 {
            if let Ok(Some(status)) = child.try_wait() {
                let mut err_buf = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_string(&mut err_buf).await;
                }
                if let Some(mut stdout) = child.stdout.take() {
                    let mut out_buf = String::new();
                    let _ = stdout.read_to_string(&mut out_buf).await;
                    if !out_buf.trim().is_empty() {
                        err_buf.push_str(" | stdout: ");
                        err_buf.push_str(&out_buf);
                    }
                }
                let snippet: String = err_buf.lines().take(8).collect::<Vec<_>>().join(" | ");
                return Err(SpawnError::Other(CoreError::Checker(format!(
                    "mihomo exited early ({status}): {snippet}"
                ))));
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
                    _workdir: workdir,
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
        if let Some(mut stdout) = child.stdout.take() {
            let mut out_buf = String::new();
            let _ = timeout(Duration::from_millis(300), stdout.read_to_string(&mut out_buf)).await;
            if !out_buf.trim().is_empty() {
                err_buf.push_str(" | stdout: ");
                err_buf.push_str(&out_buf);
            }
        }
        let snippet: String = err_buf.lines().take(8).collect::<Vec<_>>().join(" | ");
        Err(SpawnError::Other(CoreError::Checker(format!(
            "mihomo failed to listen on 127.0.0.1:{probe_port} within startup window ({snippet})"
        ))))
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
            warn!(error = %e, "failed to kill mihomo batch child");
        }
        let _ = self.child.wait().await;
    }
}

fn node_is_configurable(node: &NodeIR) -> bool {
    try_node_to_mihomo_proxy(node, "probe").is_some()
}

/// 构建完整 mihomo 配置：proxies + 每节点独立 socks listener（listener.proxy 精确绑定）。
/// JSON 是合法 YAML 子集，mihomo 可直接加载。
pub fn build_mihomo_config(nodes: &[CheckedNode], ports: &[u16]) -> Value {
    let mut proxies = Vec::new();
    let mut listeners = Vec::new();

    for (idx, item) in nodes.iter().enumerate() {
        let pname = format!("pf-{idx}");
        let Some(proxy) = try_node_to_mihomo_proxy(&item.node, &pname) else {
            continue;
        };
        let port = ports[idx];
        proxies.push(proxy);
        listeners.push(json!({
            "name": format!("in-{idx}"),
            "type": "socks",
            "listen": "127.0.0.1",
            "port": port,
            "proxy": pname,
        }));
    }

    json!({
        "allow-lan": false,
        "mode": "rule",
        "log-level": "error",
        "ipv6": false,
        "proxies": proxies,
        "listeners": listeners,
    })
}

fn is_valid_uuid(u: &str) -> bool {
    let u = u.trim();
    u.len() == 36 && u.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// 将 NodeIR 编译为 mihomo (Clash Meta) proxy 对象；非法节点返回 None 跳过（不污染整批配置）。
/// 字段映射与 ClashConverter 保持一致，并补齐 httpupgrade / h2 传输（mihomo 原生支持）。
fn try_node_to_mihomo_proxy(node: &NodeIR, name: &str) -> Option<Value> {
    let server = node.server.trim();
    if server.is_empty() || node.port == 0 {
        return None;
    }

    let mut map = Map::new();
    map.insert("name".into(), Value::String(name.to_string()));
    map.insert("server".into(), Value::String(server.to_string()));
    map.insert("port".into(), Value::Number(node.port.into()));

    match &node.protocol {
        Protocol::Shadowsocks {
            method, password, ..
        } => {
            if method.trim().is_empty() || password.is_empty() {
                return None;
            }
            map.insert("type".into(), Value::String("ss".into()));
            map.insert("cipher".into(), Value::String(method.trim().to_string()));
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
            map.insert("type".into(), Value::String("vmess".into()));
            map.insert("uuid".into(), Value::String(uuid.trim().to_string()));
            map.insert("alterId".into(), Value::Number((*alter_id).into()));
            map.insert("cipher".into(), Value::String(security.clone()));
        }
        Protocol::Vless { uuid, flow, .. } => {
            if !is_valid_uuid(uuid) {
                return None;
            }
            map.insert("type".into(), Value::String("vless".into()));
            map.insert("uuid".into(), Value::String(uuid.trim().to_string()));
            if let Some(f) = flow.as_deref().filter(|s| !s.is_empty()) {
                map.insert("flow".into(), Value::String(f.to_string()));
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
            ports,
            ..
        } => {
            if password.is_empty() {
                return None;
            }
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
        } => {
            if !is_valid_uuid(uuid) {
                return None;
            }
            map.insert("type".into(), Value::String("tuic".into()));
            map.insert("uuid".into(), Value::String(uuid.trim().to_string()));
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

    if let Some(tls) = &node.tls {
        apply_tls(&mut map, tls);
    }

    if let Some(transport) = &node.transport {
        apply_transport(&mut map, transport)?;
    }

    Some(Value::Object(map))
}

fn apply_tls(map: &mut Map<String, Value>, tls: &TlsConfig) {
    map.insert("tls".into(), Value::Bool(tls.enabled));
    if let Some(sni) = tls.sni.as_deref().filter(|s| !s.is_empty()) {
        map.insert("servername".into(), Value::String(sni.to_string()));
    }
    map.insert("skip-cert-verify".into(), Value::Bool(tls.insecure));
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

fn apply_transport(map: &mut Map<String, Value>, transport: &TransportConfig) -> Option<()> {
    match transport {
        TransportConfig::Ws { path, headers } => {
            map.insert("network".into(), Value::String("ws".into()));
            let mut ws = Map::new();
            ws.insert(
                "path".into(),
                Value::String(if path.is_empty() { "/".into() } else { path.clone() }),
            );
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
        TransportConfig::HttpUpgrade { path, host } => {
            map.insert("network".into(), Value::String("httpupgrade".into()));
            let mut opts = Map::new();
            opts.insert("path".into(), Value::String(path.clone()));
            if let Some(h) = host.as_deref().filter(|s| !s.is_empty()) {
                opts.insert("host".into(), Value::String(h.to_string()));
            }
            map.insert("httpupgrade-opts".into(), Value::Object(opts));
        }
        TransportConfig::H2 { path, host } => {
            map.insert("network".into(), Value::String("http".into()));
            map.insert(
                "http-opts".into(),
                json!({
                    "path": [path],
                    "host": host,
                }),
            );
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_core::NodeIR;
    use std::sync::Arc;

    fn trojan(server: &str) -> CheckedNode {
        CheckedNode::new(Arc::new(NodeIR {
            fingerprint: [1u8; 32],
            name: "t".into(),
            source: "t".into(),
            server: server.into(),
            port: 443,
            protocol: Protocol::Trojan {
                password: "p".into(),
            },
            tls: None,
            transport: None,
        }))
    }

    #[test]
    fn mihomo_config_binds_one_listener_per_valid_node() {
        let nodes = vec![trojan("1.1.1.1"), trojan(""), trojan("2.2.2.2")];
        let ports = vec![28001u16, 28002, 28003];
        let cfg = build_mihomo_config(&nodes, &ports);

        let proxies = cfg["proxies"].as_array().unwrap();
        let listeners = cfg["listeners"].as_array().unwrap();
        assert_eq!(proxies.len(), 2, "invalid server node must be skipped");
        assert_eq!(listeners.len(), 2);
        assert_eq!(listeners[0]["proxy"], "pf-0");
        assert_eq!(listeners[0]["port"], 28001);
        assert_eq!(listeners[1]["proxy"], "pf-2");
        assert_eq!(listeners[1]["port"], 28003);
    }
}
