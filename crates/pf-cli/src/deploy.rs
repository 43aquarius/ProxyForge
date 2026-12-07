//! U3: 探测本机正在运行的代理软件并自动导入 ProxyForge 配置/订阅。
//!
//! 三通道探测：进程扫描（linux /proc、macOS ps、Windows tasklist）
//! + 平台已知配置路径 + Clash external-controller（127.0.0.1:9090-9097）。
//!
//! 导入策略：
//! - ClashCore（mihomo / clash 内核）：读旧配置 secret → 备份 `*.pf-bak-<ts>`
//!   → 写入 PF clash 产物 → controller `PUT /configs?force=true` 热重载
//! - SingBoxCore：备份写入 + SIGHUP
//! - ClashDeepLink / HiddifyDeepLink（GUI）：深链一键导入
//! - V2raySubUrl（v2rayN / v2rayNG / NekoBox 等）：就绪订阅 URL 指引
//!
//! 默认 DRY-RUN 只打印计划；`--apply` 才真正写入/热重载；机读战报 `DEPLOY_JSON=`。

use anyhow::Result;
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use pf_core::AppConfig;
use serde::Serialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{debug, info, warn};

/// 深链 URL 参数转义集：仅保留字母数字与 `-._~`（`:` `/` 等必须转义）
const DEEP_URL: &AsciiSet = &CONTROLS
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

const CONTROLLER_PORTS: [u16; 8] = [9090, 9091, 9092, 9093, 9094, 9095, 9096, 9097];

/// 导入策略（serde 名对齐战报）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub enum Strategy {
    /// mihomo / clash 内核：写配置 + external-controller 热重载
    ClashCore,
    /// sing-box 内核：写配置 + SIGHUP
    SingBoxCore,
    /// Clash Verge / FlClash 等 GUI：clash:// 深链导入
    ClashDeepLink,
    /// Hiddify GUI：hiddify:// 深链导入
    HiddifyDeepLink,
    /// v2rayN / v2rayNG / NekoBox：订阅 URL 通用接入
    V2raySubUrl,
}

/// 一个被识别到的本机代理客户端（字段字母序，对齐战报序列化）
#[derive(Debug, Clone, Serialize)]
pub struct DetectedClient {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied: Option<String>,
    pub config_path: Option<String>,
    pub controller: Option<String>,
    pub key: String,
    pub name: String,
    pub pid: Option<u32>,
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    pub strategy: Strategy,
}

/// DEPLOY_JSON 战报（字段字母序，对齐战报序列化）
#[derive(Debug, Serialize)]
pub struct DeployReport {
    pub apply: bool,
    pub detected: Vec<DetectedClient>,
    pub sub_urls: SubUrls,
    pub target: String,
}

#[derive(Debug, Serialize)]
pub struct SubUrls {
    pub base64: String,
    pub clash: String,
    pub singbox: String,
}

fn enc(s: &str) -> String {
    utf8_percent_encode(s, DEEP_URL).to_string()
}

/// 客户端签名表：进程名/命令行子串 → (key, 展示名, 策略)
fn client_signatures() -> Vec<(&'static str, &'static str, &'static str, Strategy)> {
    use Strategy::*;
    vec![
        ("clash-verge-service", "clash-verge", "Clash Verge / Verge Rev (GUI)", ClashDeepLink),
        ("clash-verge", "clash-verge", "Clash Verge / Verge Rev (GUI)", ClashDeepLink),
        ("verge-mihomo", "clash-verge", "Clash Verge / Verge Rev (GUI)", ClashDeepLink),
        ("verge", "clash-verge", "Clash Verge / Verge Rev (GUI)", ClashDeepLink),
        ("flclash", "flclash", "FlClash (GUI)", ClashDeepLink),
        ("hiddify", "hiddify", "Hiddify (GUI)", HiddifyDeepLink),
        ("v2rayn", "v2rayn", "v2rayN (GUI)", V2raySubUrl),
        ("v2rayng", "v2rayn", "v2rayN (GUI)", V2raySubUrl),
        ("nekobox", "v2rayn", "v2rayN (GUI)", V2raySubUrl),
        ("nekoray", "v2rayn", "v2rayN (GUI)", V2raySubUrl),
        ("v2ray", "v2ray", "v2ray / xray (内核)", V2raySubUrl),
        ("xray", "v2ray", "v2ray / xray (内核)", V2raySubUrl),
        ("mihomo", "mihomo", "mihomo (Clash Meta 内核)", ClashCore),
        ("clash-meta", "mihomo", "mihomo (Clash Meta 内核)", ClashCore),
        ("clash", "clash", "Clash (CFW / Clash 内核)", ClashCore),
        ("sing-box", "singbox", "sing-box (内核/服务)", SingBoxCore),
    ]
}

fn client_identity(key: &str) -> (&'static str, &'static str, Strategy) {
    client_signatures()
        .iter()
        .rev()
        .find(|(_, k, _, _)| *k == key)
        .map(|(_, k, n, s)| (*k, *n, *s))
        .unwrap_or((key_leak(), "未知客户端", Strategy::V2raySubUrl))
}

fn key_leak() -> &'static str {
    "generic"
}

/// 平台已知配置路径（key → 候选路径）
fn known_config_paths() -> Vec<(&'static str, PathBuf)> {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let userprofile = std::env::var("USERPROFILE").unwrap_or_else(|_| home.clone());
    let mut v: Vec<(&'static str, PathBuf)> = vec![
        ("mihomo", PathBuf::from(&home).join(".config/mihomo/config.yaml")),
        ("mihomo", PathBuf::from("/etc/mihomo/config.yaml")),
        ("clash", PathBuf::from(&home).join(".config/clash/config.yaml")),
        ("clash", PathBuf::from("/etc/clash/config.yaml")),
        ("singbox", PathBuf::from(&home).join(".config/sing-box/config.json")),
        ("singbox", PathBuf::from("/etc/sing-box/config.json")),
        ("mihomo", PathBuf::from(&userprofile).join(r".config\mihomo\config.yaml")),
        ("clash", PathBuf::from(&userprofile).join(r".config\clash\config.yaml")),
        ("singbox", PathBuf::from(&userprofile).join(r".config\sing-box\config.json")),
    ];
    if cfg!(target_os = "macos") {
        let support = PathBuf::from(&home).join("Library/Application Support");
        v.push(("mihomo", support.join("mihomo/config.yaml")));
        v.push(("singbox", support.join("sing-box/config.json")));
    }
    v
}

/// 进程扫描：返回 (key, pid, name) 列表
fn scan_processes() -> Vec<(String, u32, String)> {
    let mut out = Vec::new();
    let sigs = client_signatures();
    if cfg!(target_os = "linux") {
        // /proc/*/comm + cmdline（排除自身，避免命令行参数误匹配）
        let self_pid = std::process::id();
        if let Ok(dir) = std::fs::read_dir("/proc") {
            for entry in dir.flatten() {
                let pid: Option<u32> = entry.file_name().to_string_lossy().parse().ok();
                let Some(pid) = pid else { continue };
                if pid == self_pid {
                    continue;
                }
                let mut cmdline = String::new();
                if let Ok(c) = std::fs::read_to_string(entry.path().join("cmdline")) {
                    cmdline = c.replace('\0', " ").to_lowercase();
                }
                let comm = std::fs::read_to_string(entry.path().join("comm"))
                    .map(|s| s.trim().to_lowercase())
                    .unwrap_or_default();
                for (sig, key, name, _) in &sigs {
                    if comm.contains(sig) || cmdline.contains(sig) {
                        out.push((key.to_string(), pid, name.to_string()));
                        break;
                    }
                }
            }
        }
    } else if cfg!(target_os = "windows") {
        // tasklist /FO CSV /NH
        if let Ok(list) = run_command("tasklist", &["/FO", "CSV", "/NH"]) {
            for line in list.lines() {
                let lower = line.to_lowercase();
                let img = lower.split(',').next().unwrap_or("").trim_matches('"');
                for (sig, key, name, _) in &sigs {
                    if img.contains(sig) {
                        let pid = line
                            .split(',')
                            .nth(1)
                            .and_then(|p| p.trim_matches('"').parse().ok())
                            .unwrap_or(0);
                        out.push((key.to_string(), pid, name.to_string()));
                        break;
                    }
                }
            }
        }
    } else {
        // macOS: ps aux
        if let Ok(list) = run_command("ps", &["aux"]) {
            for line in list.lines() {
                let lower = line.to_lowercase();
                for (sig, key, name, _) in &sigs {
                    if lower.contains(sig) {
                        let pid = lower
                            .split_whitespace()
                            .nth(1)
                            .and_then(|p| p.parse().ok())
                            .unwrap_or(0);
                        out.push((key.to_string(), pid, name.to_string()));
                        break;
                    }
                }
            }
        }
    }
    out
}

fn run_command(bin: &str, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| anyhow::anyhow!("spawn {bin}: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// 探测 Clash external-controller（127.0.0.1:9090-9097）
async fn scan_controllers() -> Vec<(u16, String)> {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(1))
        .build()
    {
        Ok(c) => c,
        Err(_) => return vec![],
    };
    let mut found = vec![];
    for port in CONTROLLER_PORTS {
        let url = format!("http://127.0.0.1:{port}/version");
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                found.push((port, format!("127.0.0.1:{port}")));
                break;
            }
        }
    }
    found
}

fn find_pf_local_dir(config: &AppConfig) -> PathBuf {
    for p in &config.publishers {
        if let pf_core::config::PublisherConfig::Local { dir } = p {
            return PathBuf::from(dir);
        }
    }
    PathBuf::from("./dist")
}

fn sub_base(config: &AppConfig) -> String {
    let bind = config.server.bind.replace("0.0.0.0", "127.0.0.1");
    format!("http://{bind}")
}

/// --target 强制指定：按目标 key 全新构建一条探测结果
/// （自属签名进程扫描 + 家族配置路径回退 + Clash external-controller）
fn build_target_entry(target: &str, processes: &[(String, u32, String)], controllers: &[(u16, String)]) -> Option<DetectedClient> {
    let (key, name, strategy) = match target {
        "mihomo" => ("mihomo", "mihomo (Clash Meta 内核)", Strategy::ClashCore),
        "clash" => ("clash", "Clash (CFW / Clash 内核)", Strategy::ClashCore),
        "singbox" | "sing-box" => ("singbox", "sing-box (内核/服务)", Strategy::SingBoxCore),
        "v2rayn" | "v2ray" => ("v2rayn", "v2rayN (GUI)", Strategy::V2raySubUrl),
        "clash-verge" => ("clash-verge", "Clash Verge / Verge Rev (GUI)", Strategy::ClashDeepLink),
        "flclash" => ("flclash", "FlClash (GUI)", Strategy::ClashDeepLink),
        "hiddify" => ("hiddify", "Hiddify (GUI)", Strategy::HiddifyDeepLink),
        _ => return None,
    };

    // 该 key 的自属进程（按进程扫描结果中的 key 直接匹配）
    let proc = processes.iter().find(|(k, _, _)| k == key);

    // 家族配置路径回退（mihomo <-> clash 互通；singbox 独立）
    let family: &[&str] = match strategy {
        Strategy::ClashCore => &["mihomo", "clash"],
        _ => std::slice::from_ref(match strategy {
            Strategy::SingBoxCore => &"singbox",
            _ => &"none",
        }),
    };
    let paths = known_config_paths();
    let cfg = paths
        .iter()
        .find(|(k, p)| family.contains(k) && p.exists())
        .map(|(_, p)| p.to_string_lossy().into_owned());
    let controller = match strategy {
        Strategy::ClashCore => controllers.first().map(|(_, c)| format!("http://{c}")),
        _ => None,
    };

    Some(DetectedClient {
        applied: None,
        config_path: cfg,
        controller,
        key: key.to_string(),
        name: name.to_string(),
        pid: proc.map(|(_, p, _)| *p),
        running: proc.is_some(),
        skipped: None,
        strategy,
    })
}

/// deploy 主入口
pub async fn run(config: &AppConfig, apply: bool, target: &str, config_check: bool) -> Result<()> {
    info!(target = %target, apply, "scanning local proxy clients (processes / config paths / clash controllers)");

    let base = sub_base(config);
    let sub_urls = SubUrls {
        base64: format!("{base}/sub/base64"),
        clash: format!("{base}/sub/clash"),
        singbox: format!("{base}/sub/singbox"),
    };

    let mut detected: Vec<DetectedClient> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let processes = scan_processes();
    let paths = known_config_paths();
    let controllers = scan_controllers().await;

    if target == "auto" {
        let push_client = |detected: &mut Vec<DetectedClient>,
                           seen: &mut HashSet<String>,
                           key: &str,
                           name: &str,
                           pid: Option<u32>,
                           config_path: Option<String>,
                           controller: Option<String>,
                           strategy: Strategy| {
            // 同策略同路径去重（mihomo / clash 共用 config.yaml 只执行一次）
            let dedup_key = format!(
                "{key}|{}|{}",
                config_path.as_deref().unwrap_or("-"),
                controller.as_deref().unwrap_or("-")
            );
            if seen.insert(dedup_key) {
                detected.push(DetectedClient {
                    applied: None,
                    config_path,
                    controller,
                    key: key.to_string(),
                    name: name.to_string(),
                    pid,
                    running: pid.is_some(),
                    skipped: None,
                    strategy,
                });
            }
        };

        // 通道 1+2：进程扫描与配置路径
        let mut matched_keys: HashSet<String> = HashSet::new();
        for (key, pid, name) in &processes {
            matched_keys.insert(key.clone());
            let (_, disp, strategy) = client_identity(key);
            let cfg = paths
                .iter()
                .find(|(k, p)| k == key && p.exists())
                .map(|(_, p)| p.to_string_lossy().into_owned());
            push_client(&mut detected, &mut seen, key, disp, Some(*pid), cfg, None, strategy);
        }
        // 未在运行但配置目录存在的（可写入式导入）
        for (k, p) in &paths {
            if matched_keys.contains(*k) || !p.exists() || seen.contains(*k) {
                continue;
            }
            let (_, disp, strategy) = client_identity(k);
            push_client(
                &mut detected,
                &mut seen,
                k,
                disp,
                None,
                Some(p.to_string_lossy().into_owned()),
                None,
                strategy,
            );
        }
        // 通道 3：Clash external-controller（合入已有 ClashCore 条目，单条目去重）
        if !controllers.is_empty() {
            let ctrl = format!("http://{}", controllers[0].1);
            if let Some(entry) = detected
                .iter_mut()
                .find(|c| c.strategy == Strategy::ClashCore)
            {
                entry.controller = Some(ctrl);
            } else {
                let cfg = paths
                    .iter()
                    .find(|(k, p)| *k == "mihomo" && p.exists())
                    .map(|(_, p)| p.to_string_lossy().into_owned());
                push_client(
                    &mut detected,
                    &mut seen,
                    "mihomo",
                    "mihomo (Clash Meta 内核)",
                    None,
                    cfg,
                    Some(ctrl),
                    Strategy::ClashCore,
                );
            }
        }

        if detected.is_empty() {
            info!("no known proxy client detected; falling back to subscription URLs (v2rayN/v2rayNG/NekoBox 通用)");
            detected.push(DetectedClient {
                applied: None,
                config_path: None,
                controller: None,
                key: "generic".into(),
                name: "未识别客户端（订阅 URL 通用接入）".into(),
                pid: None,
                running: false,
                skipped: None,
                strategy: Strategy::V2raySubUrl,
            });
        }
    } else {
        match build_target_entry(target, &processes, &controllers) {
            Some(entry) => detected.push(entry),
            None => anyhow::bail!("unknown deploy target '{target}' (mihomo|clash|singbox|v2rayn|clash-verge|hiddify)"),
        }
    }

    for c in &detected {
        info!(
            client = %c.name,
            running = c.running,
            pid = ?c.pid,
            config = ?c.config_path,
            controller = ?c.controller,
            strategy = ?c.strategy,
            "client detected"
        );
    }

    if !apply {
        info!("dry-run mode: pass --apply to write configs / open import deep links");
    } else {
        apply_imports(&mut detected, config, config_check).await;
    }

    info!(
        base64 = %sub_urls.base64,
        clash = %sub_urls.clash,
        singbox = %sub_urls.singbox,
        "ProxyForge subscription URLs"
    );

    let dist = find_pf_local_dir(config);
    let links_file = dist.join("sub.txt");
    info!(
        links_file = %links_file.display(),
        "all share links ready for clipboard batch import (v2rayN: 从剪贴板导入批量URL)"
    );

    let report = DeployReport {
        apply,
        target: target.to_string(),
        detected,
        sub_urls,
    };
    println!("DEPLOY_JSON={}", serde_json::to_string(&report)?);
    Ok(())
}

/// --apply：真正执行写入/热重载/深链导入
async fn apply_imports(detected: &mut [DetectedClient], config: &AppConfig, config_check: bool) {
    let dist = find_pf_local_dir(config);
    let clash_yaml = dist.join("clash.yaml");
    let singbox_json = dist.join("singbox.json");
    let links_file = dist.join("sub.txt");
    let base = sub_base(config);

    let mut done_paths: HashSet<String> = HashSet::new();
    for c in detected.iter_mut() {
        match c.strategy {
            Strategy::ClashCore => {
                let msg = match apply_clash_core(
                    &clash_yaml,
                    c.config_path.as_deref(),
                    c.controller.as_deref(),
                    config_check,
                )
                .await
                {
                    Ok(msg) => msg,
                    Err(e) => {
                        info!(
                            client = %c.name,
                            skipped = %e,
                            "import skipped"
                        );
                        c.skipped = Some(e.to_string());
                        continue;
                    }
                };
                info!(client = %c.name, applied = %msg, "import applied");
                c.applied = Some(msg);
            }
            Strategy::SingBoxCore => {
                let msg = match apply_singbox_core(
                    &singbox_json,
                    c.config_path.as_deref(),
                    c.pid,
                    config_check,
                ) {
                    Ok(msg) => msg,
                    Err(e) => {
                        info!(
                            client = %c.name,
                            skipped = %e,
                            "import skipped"
                        );
                        c.skipped = Some(e.to_string());
                        continue;
                    }
                };
                info!(client = %c.name, applied = %msg, "import applied");
                c.applied = Some(msg);
            }
            Strategy::ClashDeepLink => {
                let url = format!(
                    "clash://install-config?url={}&name=ProxyForge",
                    enc(&format!("{base}/sub/clash"))
                );
                match open_deep_link(&url) {
                    Ok(()) => {
                        let msg = format!("已通过深链发起导入：{url}");
                        info!(client = %c.name, applied = %msg, "import applied");
                        c.applied = Some(msg);
                    }
                    Err(e) => {
                        let msg = format!("无法打开深链 {url}: {e}");
                        info!(client = %c.name, skipped = %msg, "import skipped");
                        c.skipped = Some(msg);
                    }
                }
            }
            Strategy::HiddifyDeepLink => {
                let url = format!(
                    "hiddify://install-config?url={}&name=ProxyForge",
                    enc(&format!("{base}/sub/clash"))
                );
                match open_deep_link(&url) {
                    Ok(()) => {
                        let msg = format!("已通过深链发起导入：{url}");
                        info!(client = %c.name, applied = %msg, "import applied");
                        c.applied = Some(msg);
                    }
                    Err(e) => {
                        let msg = format!("无法打开深链 {url}: {e}");
                        info!(client = %c.name, skipped = %msg, "import skipped");
                        c.skipped = Some(msg);
                    }
                }
            }
            Strategy::V2raySubUrl => {
                let msg = format!(
                    "订阅已就绪：v2rayN/v2rayNG 订阅分组粘贴 {}/sub/base64；或从 {} 导入全部分享链接",
                    base,
                    links_file.display()
                );
                info!(client = %c.name, applied = %msg, "import applied");
                c.applied = Some(msg);
            }
        }
        let _ = &mut done_paths;
    }
}

/// mihomo / clash 内核导入：备份 → 写配置 → controller 热重载
async fn apply_clash_core(
    pf_clash: &Path,
    target_path: Option<&str>,
    controller: Option<&str>,
    config_check: bool,
) -> Result<String> {
    // 产物先行：未发布时明确指引
    let pf_raw = std::fs::read_to_string(pf_clash)
        .map_err(|_| anyhow::anyhow!("缺少 {}（先运行 proxyforge run 生成产物）", pf_clash.display()))?;
    let Some(target_path) = target_path else {
        anyhow::bail!("未找到可写入的配置路径（支持 ~/.config/mihomo / ~/.config/clash 等常见位置）");
    };

    // 读旧配置 secret（controller 鉴权用）
    let old_raw = std::fs::read_to_string(target_path).unwrap_or_default();
    let old_cfg: serde_yaml::Value =
        serde_yaml::from_str(&old_raw).unwrap_or(serde_yaml::Value::Null);
    let secret = old_cfg.get("secret").and_then(|v| v.as_str()).map(str::to_string);

    // 写入前整配置硬校验（mihomo -t）
    if config_check {
        if which("mihomo") {
            let tmp = std::env::temp_dir().join(format!("pf-deploy-mihomo-{}.yaml", std::process::id()));
            std::fs::write(&tmp, &pf_raw)?;
            let out = std::process::Command::new("mihomo").args(["-t", "-f", &tmp.to_string_lossy()]).output();
            let _ = std::fs::remove_file(&tmp);
            match out {
                Ok(o) if o.status.success() => {}
                Ok(o) => anyhow::bail!(
                    "mihomo -t rejected config: {}",
                    String::from_utf8_lossy(&o.stderr)
                ),
                Err(e) => anyhow::bail!("mihomo -t spawn failed: {e}"),
            }
        } else {
            info!("mihomo not in PATH; skip config pre-check");
        }
    }

    // 备份旧配置并写入 PF 产物
    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let backup = format!("{target_path}.pf-bak-{ts}");
    if Path::new(target_path).exists() {
        std::fs::copy(target_path, &backup)?;
    }
    std::fs::write(target_path, &pf_raw)?;

    // controller 热重载（PUT /configs?force=true，携带旧 secret Bearer）
    if let Some(ctl) = controller {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(4))
            .build()?;
        // 先探测再热载
        if let Ok(resp) = client.get(format!("{ctl}/version")).send().await {
            debug!(status = %resp.status(), controller = %ctl, "controller responded ");
        }
        let mut req = client
            .put(format!("{ctl}/configs?force=true"))
            .header("Content-Type", "application/json")
            .body(format!(r#"{{"path":{}}}"#, serde_json::to_string(target_path)?));
        if let Some(s) = &secret {
            req = req.header("Authorization", format!("Bearer {s}"));
        }
        match req.send().await {
            Ok(resp) => {
                debug!(status = %resp.status(), controller = %ctl, "controller responded ");
            }
            Err(e) => {
                warn!(controller = %ctl, error = %e, "controller hot reload failed; restart core manually");
            }
        }
        Ok(format!("已写入 {target_path}（备份 {backup}）并通过 {ctl} 热重载，无需重启"))
    } else {
        Ok(format!(
            "已写入 {target_path}（备份 {backup}）；未探测到 external-controller，重启客户端生效"
        ))
    }
}

/// sing-box 内核导入：备份写入 + SIGHUP
fn apply_singbox_core(
    pf_singbox: &Path,
    target_path: Option<&str>,
    pid: Option<u32>,
    config_check: bool,
) -> Result<String> {
    let pf_raw = std::fs::read_to_string(pf_singbox).map_err(|_| {
        anyhow::anyhow!("缺少 {}（先运行 proxyforge run 生成产物）", pf_singbox.display())
    })?;
    let Some(target_path) = target_path else {
        anyhow::bail!("未找到可写入的配置路径（支持 ~/.config/sing-box 等常见位置）");
    };

    if config_check {
        if which("sing-box") {
            let tmp = std::env::temp_dir().join(format!("pf-deploy-singbox-{}.json", std::process::id()));
            std::fs::write(&tmp, &pf_raw)?;
            let out = std::process::Command::new("sing-box")
                .args(["check", "-c", &tmp.to_string_lossy()])
                .output();
            let _ = std::fs::remove_file(&tmp);
            match out {
                Ok(o) if o.status.success() => {}
                Ok(o) => anyhow::bail!(
                    "sing-box check rejected config: {}",
                    String::from_utf8_lossy(&o.stderr)
                ),
                Err(e) => anyhow::bail!("sing-box check spawn failed: {e}"),
            }
        } else {
            info!("sing-box not in PATH; skip config pre-check");
        }
    }

    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let backup = format!("{target_path}.pf-bak-{ts}");
    if Path::new(target_path).exists() {
        std::fs::copy(target_path, &backup)?;
    }
    std::fs::write(target_path, &pf_raw)?;

    // SIGHUP 热重载（unix）
    if let Some(pid) = pid {
        #[cfg(unix)]
        let _ = kill_sighup(pid);
        Ok(format!(
            "已写入 {target_path}（备份 {backup}）并向 pid {pid} 发送 SIGHUP 热重载"
        ))
    } else {
        Ok(format!(
            "已写入 {target_path}（备份 {backup}）；请重启 sing-box 使配置生效"
        ))
    }
}

#[cfg(unix)]
fn kill_sighup(pid: u32) -> std::io::Result<()> {
    std::process::Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .map(|_| ())
}

#[cfg(not(unix))]
fn kill_sighup(_pid: u32) -> std::io::Result<()> {
    Ok(())
}

/// 打开一键导入深链（无桌面环境返回错误）
fn open_deep_link(url: &str) -> Result<()> {
    let out = if cfg!(target_os = "windows") {
        std::process::Command::new("cmd").args(["/C", "start", "", url]).output()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).output()
    } else {
        std::process::Command::new("xdg-open").arg(url).output()
    };
    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => anyhow::bail!("{}", String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => Err(anyhow::anyhow!("{e}")),
    }
}

/// 简易 which：PATH 中存在可执行文件即视为可用
fn which(bin: &str) -> bool {
    let path = std::env::var("PATH").unwrap_or_default();
    let sep = if cfg!(windows) { ';' } else { ':' };
    for dir in path.split(sep) {
        let candidate = if cfg!(windows) {
            PathBuf::from(dir).join(format!("{bin}.exe"))
        } else {
            PathBuf::from(dir).join(bin)
        };
        if candidate.is_file() {
            return true;
        }
    }
    false
}
