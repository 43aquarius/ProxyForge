//! 本机已运行代理的自动探测（v0.7.1）。
//!
//! 检测 URL / 拉取订阅源 / GitHub 仓库发现 / 内核下载等 pf 自身的出站请求，
//! 可以直接复用电脑上已经运行的代理（Clash Verge / v2rayN / 系统代理等）。
//!
//! 探测优先级：
//! 1. 环境变量 HTTPS_PROXY / https_proxy / HTTP_PROXY / http_proxy / ALL_PROXY / all_proxy
//! 2. 系统代理设置（Windows 注册表 Internet Settings / macOS scutil --proxy）
//! 3. 常见本地代理端口探测（7890 Clash / 7897 Clash Verge / 10808 v2rayN / 1080 ...）
//!    通过候选端口实际请求 generate_204，能通才算命中
//!
//! 配置文件显式 `proxy_url` 始终优先；探测结果仅在未显式配置时使用。

use std::time::Duration;
use tracing::{info, warn};

/// 常见本地代理端口（HTTP/SOCKS 混合端口，reqwest 均可走 http 代理协议）
const COMMON_PORTS: &[u16] = &[
    7890,  // Clash 经典默认
    7897,  // Clash Verge 默认
    7899,  // FlClash / 部分客户端
    2080,  // NekoBox / 部分客户端
    20171, // v2rayN http 默认（旧版）
    10809, // v2rayN http 默认
    10808, // v2rayN socks 默认（混合端口场景）
    1080,  // 通用 socks/http
    8889,  // 部分客户端
    6152,  // Surge for Mac
    9090,  // 部分一键脚本
];

/// 规范化代理地址：补全 scheme，剔除非法输入
fn normalize_proxy(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    // Windows 注册表可能是 "http=host:port;https=host:port"，取第一段
    let first = raw
        .split(';')
        .find(|s| !s.trim().is_empty())?
        .trim();
    // "http=127.0.0.1:7890" → "127.0.0.1:7890"
    let addr = match first.split_once('=') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") => rest.trim(),
        _ => first,
    };
    if addr.is_empty() {
        return None;
    }
    let normalized = if addr.starts_with("http://") || addr.starts_with("https://") || addr.starts_with("socks5://") || addr.starts_with("socks5h://") {
        addr.to_string()
    } else if addr.contains("://") {
        // 不认识的 scheme 不用
        return None;
    } else {
        format!("http://{addr}")
    };
    // 必须有 host:port 形态
    let without_scheme = normalized
        .split("://")
        .nth(1)
        .unwrap_or(&normalized);
    if without_scheme.contains(':') {
        Some(normalized)
    } else {
        None
    }
}

/// 从环境变量读取代理地址
pub fn env_proxy() -> Option<String> {
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(v) = std::env::var(key) {
            if let Some(p) = normalize_proxy(&v) {
                return Some(p);
            }
        }
    }
    None
}

/// Windows 系统代理（注册表 Internet Settings）
fn windows_system_proxy() -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let output = std::process::Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut enabled = false;
    let mut server: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("ProxyEnable") {
            enabled = v.trim_end().ends_with('1');
        } else if let Some(v) = line.strip_prefix("ProxyServer") {
            // 行格式: ProxyServer    REG_SZ    127.0.0.1:7890
            if let Some(idx) = v.find("REG_SZ") {
                server = Some(v[idx + "REG_SZ".len()..].trim().to_string());
            }
        }
    }
    if !enabled {
        return None;
    }
    server.and_then(|s| normalize_proxy(&s))
}

/// macOS 系统代理（scutil --proxy）
fn macos_system_proxy() -> Option<String> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let output = std::process::Command::new("scutil").arg("--proxy").output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut enabled = false;
    let mut host: Option<String> = None;
    let mut port: Option<u16> = None;
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.first().copied() {
            Some("HTTPEnable") => enabled = parts.get(2) == Some(&"1"),
            Some("HTTPProxy") => host = parts.get(2).map(|s| s.to_string()),
            Some("HTTPPort") => port = parts.get(2).and_then(|s| s.parse().ok()),
            _ => {}
        }
    }
    if !enabled {
        return None;
    }
    match (host, port) {
        (Some(h), Some(p)) => normalize_proxy(&format!("{h}:{p}")),
        _ => None,
    }
}

/// 通过候选端口实际请求外网，验证代理可用（1.5s 快速失败）
async fn probe_port(port: u16) -> bool {
    let proxy = format!("http://127.0.0.1:{port}");
    let Ok(parsed) = reqwest::Proxy::all(&proxy) else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(parsed)
        .timeout(Duration::from_millis(1500))
        .build()
    else {
        return false;
    };
    let targets = [
        "http://www.gstatic.com/generate_204",
        "http://cp.cloudflare.com/generate_204",
    ];
    for url in targets {
        if let Ok(resp) = client.get(url).send().await {
            if resp.status().as_u16() == 204 || resp.status().is_success() {
                info!(port, url, "local proxy port probed reachable");
                return true;
            }
        }
    }
    false
}

/// 完整探测入口：环境变量 → 系统代理 → 常见端口探测。
/// 返回可直接写入 `config.proxy_url` 的代理地址。
pub async fn detect_system_proxy() -> Option<String> {
    if let Some(p) = env_proxy() {
        info!(proxy = %p, "using proxy from environment variables");
        return Some(p);
    }
    if let Some(p) = windows_system_proxy() {
        info!(proxy = %p, "using system proxy (Windows Internet Settings)");
        return Some(p);
    }
    if let Some(p) = macos_system_proxy() {
        info!(proxy = %p, "using system proxy (macOS scutil)");
        return Some(p);
    }
    // 常见端口并发探测（无代理环境下全部超时也只等一轮，避免逐个串行拖慢启动）
    let probes = COMMON_PORTS.iter().map(|p| probe_port(*p));
    let results = futures::future::join_all(probes).await;
    for (port, ok) in COMMON_PORTS.iter().zip(results) {
        if ok {
            let p = format!("http://127.0.0.1:{port}");
            info!(proxy = %p, "using locally running proxy detected by port probe");
            return Some(p);
        }
    }
    warn!("no local proxy detected; outbound requests will go direct");
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_adds_scheme_and_keeps_socks() {
        assert_eq!(
            normalize_proxy("127.0.0.1:7890").as_deref(),
            Some("http://127.0.0.1:7890")
        );
        assert_eq!(
            normalize_proxy("http://127.0.0.1:7890").as_deref(),
            Some("http://127.0.0.1:7890")
        );
        assert_eq!(
            normalize_proxy("socks5://127.0.0.1:10808").as_deref(),
            Some("socks5://127.0.0.1:10808")
        );
    }

    #[test]
    fn normalize_windows_registry_forms() {
        // Windows 注册表常见多段格式
        assert_eq!(
            normalize_proxy("http=127.0.0.1:7890;https=127.0.0.1:7890").as_deref(),
            Some("http://127.0.0.1:7890")
        );
        // https= 开头也取第一段
        assert_eq!(
            normalize_proxy("https=127.0.0.1:7897").as_deref(),
            Some("http://127.0.0.1:7897")
        );
    }

    #[test]
    fn normalize_rejects_garbage() {
        assert_eq!(normalize_proxy(""), None);
        assert_eq!(normalize_proxy("   "), None);
        // 未知 scheme
        assert_eq!(normalize_proxy("ftp://1.2.3.4:21"), None);
        // 没有 port
        assert_eq!(normalize_proxy("127.0.0.1"), None);
    }
}
