use pf_core::{NodeFingerprint, NodeIR, Protocol, TransportConfig};

/// 计算节点确定性指纹：忽略节点名称与来源，仅对核心连接参数做 blake3 哈希
pub fn compute_fingerprint(node: &NodeIR) -> NodeFingerprint {
    let mut hasher = blake3::Hasher::new();
    hasher.update(node.server.trim().to_lowercase().as_bytes());
    hasher.update(&node.port.to_be_bytes());

    match &node.protocol {
        Protocol::Shadowsocks { method, password, .. } => {
            hasher.update(b"ss:");
            hasher.update(method.as_bytes());
            hasher.update(password.as_bytes());
        }
        Protocol::Vmess { uuid, alter_id, .. } => {
            hasher.update(b"vmess:");
            hasher.update(uuid.to_lowercase().as_bytes());
            hasher.update(&alter_id.to_be_bytes());
        }
        Protocol::Vless { uuid, flow, .. } => {
            hasher.update(b"vless:");
            hasher.update(uuid.to_lowercase().as_bytes());
            if let Some(f) = flow {
                hasher.update(f.as_bytes());
            }
        }
        Protocol::Trojan { password } => {
            hasher.update(b"trojan:");
            hasher.update(password.as_bytes());
        }
        Protocol::Hysteria2 {
            password,
            obfs,
            ports,
            ..
        } => {
            hasher.update(b"hy2:");
            hasher.update(password.as_bytes());
            if let Some(o) = obfs {
                hasher.update(o.as_bytes());
            }
            if let Some(p) = ports {
                hasher.update(p.as_bytes());
            }
        }
        Protocol::Tuic { uuid, password, .. } => {
            hasher.update(b"tuic:");
            hasher.update(uuid.to_lowercase().as_bytes());
            hasher.update(password.as_bytes());
        }
        Protocol::Socks5 { username, password } => {
            hasher.update(b"socks5:");
            if let Some(u) = username {
                hasher.update(u.as_bytes());
            }
            if let Some(p) = password {
                hasher.update(p.as_bytes());
            }
        }
    }

    if let Some(tls) = &node.tls {
        if let Some(sni) = &tls.sni {
            hasher.update(sni.to_lowercase().as_bytes());
        }
    }

    if let Some(transport) = &node.transport {
        match transport {
            TransportConfig::Ws { path, .. } => {
                hasher.update(b"ws:");
                hasher.update(path.as_bytes());
            }
            TransportConfig::Grpc { service_name } => {
                hasher.update(b"grpc:");
                hasher.update(service_name.as_bytes());
            }
            TransportConfig::HttpUpgrade { path, .. } => {
                hasher.update(b"httpupgrade:");
                hasher.update(path.as_bytes());
            }
            TransportConfig::H2 { path, .. } => {
                hasher.update(b"h2:");
                hasher.update(path.as_bytes());
            }
        }
    }

    *hasher.finalize().as_bytes()
}
