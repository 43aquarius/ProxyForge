//! 内核解析与自动供给（mihomo / sing-box）。
//!
//! 解析优先级（v0.7.1，release 重新捆绑内核 + 本机已有则去重）：
//! 1. 配置显式路径（存在即用）
//! 2. PATH 中的裸命令名
//! 3. 本机已装代理软件携带的内核（Clash Verge / FlClash / Hiddify / v2rayN 等，
//!    关键词引导的有界目录扫描，不整盘遍历）——命中后自动删除包内捆绑内核与
//!    ./data/kernels 缓存副本，防止重复占盘
//! 4. 包内捆绑内核（与可执行文件同目录的 mihomo / sing-box，release 随包附带）
//! 5. 本地缓存目录（默认 ./data/kernels，上次自动下载的产物）
//! 6. 自动下载（GitHub Releases 最新版，直连失败自动走 ghfast.top 镜像；
//!    支持 .gz / .zip / .tar.gz 自动解压，下载后执行 version 冒烟）
//!
//! 全部失败时返回 None，调用方走既有的优雅降级路径（跳过双内核复验等）。

use serde::Serialize;
use std::collections::VecDeque;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelKind {
    Mihomo,
    SingBox,
}

impl KernelKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Mihomo => "mihomo",
            Self::SingBox => "sing-box",
        }
    }

    /// GitHub Releases 仓库（owner, repo）
    fn repo(self) -> (&'static str, &'static str) {
        match self {
            Self::Mihomo => ("MetaCubeX", "mihomo"),
            Self::SingBox => ("SagerNet", "sing-box"),
        }
    }

    /// 本机扫描时的候选内核文件名（不同客户端命名不一：mihomo / clash-meta / singbox ...）
    fn bin_candidates(self) -> &'static [&'static str] {
        match self {
            Self::Mihomo => &[
                "mihomo",
                "mihomo.exe",
                "clash-meta",
                "clash-meta.exe",
                "clash-verge-mihomo",
                "clash-verge-mihomo.exe",
                "clash-meta-alpha",
                "clash-meta-alpha.exe",
            ],
            Self::SingBox => &[
                "sing-box",
                "sing-box.exe",
                "singbox",
                "singbox.exe",
                "sing-box-beta",
                "sing-box-beta.exe",
            ],
        }
    }

    /// 下载后冒烟的版本参数（mihomo -v / sing-box version）
    fn version_args(self) -> &'static [&'static str] {
        match self {
            Self::Mihomo => &["-v"],
            Self::SingBox => &["version"],
        }
    }

    /// 缓存/落盘时的规范文件名（Windows 自动补 .exe）
    fn canonical_name(self) -> String {
        if cfg!(windows) {
            format!("{}.exe", self.label())
        } else {
            self.label().to_string()
        }
    }
}

/// 解析结果：内核路径 + 来源（供日志与控制台展示）
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedKernel {
    pub path: String,
    /// configured / path / device / bundled / cache / downloaded
    pub source: &'static str,
}

/// 完整解析入口：配置路径 → PATH → 本机扫描 → 包内捆绑 → 缓存 → 自动下载。
/// `allow_download = false` 时跳过下载（validate / ingest --no-verify 等不需要内核的命令）。
pub async fn ensure_kernel(
    kind: KernelKind,
    configured: &str,
    proxy_url: Option<&str>,
    cache_dir: &Path,
    allow_download: bool,
) -> Option<ResolvedKernel> {
    // 1. 配置显式路径（含相对/绝对路径形式）
    let configured_path = Path::new(configured);
    if configured_path.is_file() {
        return Some(ResolvedKernel {
            path: configured.to_string(),
            source: "configured",
        });
    }

    // 2. PATH 中的裸命令名
    if !configured_path.components().any(|c| matches!(c, std::path::Component::Normal(_)))
        || !configured.contains('/')
    {
        if let Some(hit) = find_in_path(configured) {
            return Some(ResolvedKernel {
                path: hit.to_string_lossy().into_owned(),
                source: "path",
            });
        }
    }

    // 3. 本机已装代理软件携带的内核（关键词引导有界扫描）
    if let Some(hit) = scan_device_for_kernel(kind) {
        info!(
            kernel = kind.label(),
            bin = %hit.display(),
            "kernel resolved from locally installed proxy software"
        );
        // v0.7.1：本机已有内核 → 删除包内捆绑副本与下载缓存，防止重复占盘
        remove_redundant_kernels(kind, bundled_kernel_path(kind), cache_dir);
        return Some(ResolvedKernel {
            path: hit.to_string_lossy().into_owned(),
            source: "device",
        });
    }

    // 4. 包内捆绑内核（release 随包附带，与可执行文件同目录）
    if let Some(bundled) = bundled_kernel_path(kind) {
        info!(
            kernel = kind.label(),
            bin = %bundled.display(),
            "kernel resolved from bundled sidecar"
        );
        return Some(ResolvedKernel {
            path: bundled.to_string_lossy().into_owned(),
            source: "bundled",
        });
    }

    // 5. 本地缓存（上次自动下载的产物）
    let cache_hit = cache_dir.join(kind.canonical_name());
    if cache_hit.is_file() {
        info!(
            kernel = kind.label(),
            bin = %cache_hit.display(),
            "kernel resolved from local cache"
        );
        return Some(ResolvedKernel {
            path: cache_hit.to_string_lossy().into_owned(),
            source: "cache",
        });
    }

    // 6. 自动下载（仅对需要内核的命令启用；网络不通时快速失败）
    if !allow_download {
        warn!(
            kernel = kind.label(),
            "kernel unresolved (download skipped for this command); related stages degrade gracefully"
        );
        return None;
    }
    match download_kernel(kind, proxy_url, cache_dir).await {
        Some(path) => {
            info!(
                kernel = kind.label(),
                bin = %path.display(),
                "kernel auto-downloaded to cache"
            );
            Some(ResolvedKernel {
                path: path.to_string_lossy().into_owned(),
                source: "downloaded",
            })
        }
        None => {
            warn!(
                kernel = kind.label(),
                "kernel not resolvable (configured/PATH/device/cache/download all failed); \
                 dual-kernel stages will degrade gracefully"
            );
            None
        }
    }
}

/// PATH 查找（Windows 自动补 .exe）
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let raw = name.trim();
    if raw.is_empty() {
        return None;
    }
    let path = std::env::var("PATH").unwrap_or_default();
    let sep = if cfg!(windows) { ';' } else { ':' };
    for dir in path.split(sep) {
        if dir.is_empty() {
            continue;
        }
        let candidate = if cfg!(windows) {
            PathBuf::from(dir).join(format!("{raw}.exe"))
        } else {
            PathBuf::from(dir).join(raw)
        };
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// 扫描根目录：按 OS 汇总"代理软件会安装到"的高价值位置（不整盘遍历）
fn scan_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let push_env = |roots: &mut Vec<PathBuf>, key: &str| {
        if let Ok(v) = std::env::var(key) {
            if !v.trim().is_empty() {
                roots.push(PathBuf::from(v));
            }
        }
    };
    let push_home = |roots: &mut Vec<PathBuf>, rel: &str| {
        if let Ok(home) = std::env::var("HOME") {
            roots.push(PathBuf::from(home).join(rel));
        }
    };

    if cfg!(windows) {
        for key in [
            "LOCALAPPDATA",
            "APPDATA",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "PROGRAMDATA",
        ] {
            push_env(&mut roots, key);
        }
    } else if cfg!(target_os = "macos") {
        for p in ["/Applications", "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
            roots.push(PathBuf::from(p));
        }
        push_home(&mut roots, "Library/Application Support");
        push_home(&mut roots, ".local/bin");
    } else {
        for p in [
            "/usr/bin",
            "/usr/local/bin",
            "/opt",
            "/opt/homebrew/bin",
            "/snap/bin",
        ] {
            roots.push(PathBuf::from(p));
        }
        push_home(&mut roots, ".local/bin");
        push_home(&mut roots, ".local/share");
        push_home(&mut roots, ".config");
    }

    // 可执行文件同目录不再纳入本机扫描（v0.7.1 起该位置专用于包内捆绑内核，
    // 由 bundled_kernel_path 单独识别，避免与 device 来源混淆）

    roots.retain(|p| p.is_dir());
    roots
}

/// 包内捆绑内核路径：与可执行文件同目录的 mihomo / sing-box（release 随包附带）
pub fn bundled_kernel_path(kind: KernelKind) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join(kind.canonical_name());
    candidate.is_file().then_some(candidate)
}

/// v0.7.1 去重：本机已检测到可用内核时，删除包内捆绑副本与下载缓存副本
fn remove_redundant_kernels(kind: KernelKind, bundled: Option<PathBuf>, cache_dir: &Path) {
    let mut victims: Vec<PathBuf> = Vec::new();
    if let Some(bundled) = bundled {
        victims.push(bundled);
    }
    let cached = cache_dir.join(kind.canonical_name());
    if cached.is_file() {
        victims.push(cached);
    }
    for path in victims {
        match std::fs::remove_file(&path) {
            Ok(()) => info!(
                kernel = kind.label(),
                removed = %path.display(),
                "redundant kernel copy removed (local kernel takes precedence)"
            ),
            Err(e) => warn!(
                kernel = kind.label(),
                path = %path.display(),
                error = %e,
                "failed to remove redundant kernel copy"
            ),
        }
    }
}

/// 目录名关键词：命中才继续下钻（避免遍历整个 Program Files / Application Support）
const DIR_KEYWORDS: &[&str] = &[
    "clash",
    "mihomo",
    "singbox",
    "sing-box",
    "sing",
    "hiddify",
    "v2ray",
    "flclash",
    "verge",
    "neko",
    "karing",
    "husi",
    "proxy",
];

const MAX_SCAN_DEPTH: usize = 5;

/// 关键词引导的有界目录扫描：根目录全下钻一层，之后只下钻命中关键词的目录。
pub fn scan_for_kernel(kind: KernelKind, roots: &[PathBuf]) -> Option<PathBuf> {
    let candidates: Vec<String> = kind
        .bin_candidates()
        .iter()
        .map(|s| s.to_lowercase())
        .collect();

    let mut queue: VecDeque<(PathBuf, usize)> = roots.iter().cloned().map(|p| (p, 0usize)).collect();
    let mut visited = 0usize;

    while let Some((dir, depth)) = queue.pop_front() {
        visited += 1;
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if file_type.is_file() {
                if candidates.iter().any(|c| name == *c) && is_executable(&entry.path()) {
                    return Some(entry.path());
                }
            } else if file_type.is_dir()
                && depth + 1 <= MAX_SCAN_DEPTH
                && depth == 0
            {
                // 根目录层直接下钻（根本身就是高价值位置）
                queue.push_back((entry.path(), depth + 1));
            } else if file_type.is_dir()
                && depth + 1 <= MAX_SCAN_DEPTH
                && DIR_KEYWORDS.iter().any(|kw| name.contains(kw))
            {
                // 非根层只下钻命中关键词的目录
                queue.push_back((entry.path(), depth + 1));
            }
        }
    }
    let _ = visited;
    None
}

/// 汇总本机所有扫描根并查找内核
pub fn scan_device_for_kernel(kind: KernelKind) -> Option<PathBuf> {
    let roots = scan_roots();
    if roots.is_empty() {
        return None;
    }
    scan_for_kernel(kind, &roots)
}

fn is_executable(path: &Path) -> bool {
    if cfg!(windows) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// 平台关键字（GitHub Releases 资产命名口径：linux/windows/darwin + amd64/arm64）
fn platform_keywords() -> (&'static str, &'static str) {
    let os = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    };
    (os, arch)
}

/// 资产名匹配规则（纯函数，单测覆盖）：
/// - mihomo: `mihomo-{os}-{arch}-vX.Y.Z.gz|.zip`，排除 alpha / compatible / 调试符号
/// - sing-box: `sing-box-X.Y.Z-{os}-{arch}.tar.gz|.zip`，排除 sha256 / debug
fn asset_matches(kind: KernelKind, name: &str, os_kw: &str, arch_kw: &str) -> bool {
    let lower = name.to_lowercase();
    if !lower.contains(os_kw) || !lower.contains(arch_kw) {
        return false;
    }
    let archive_ok = lower.ends_with(".gz") || lower.ends_with(".zip") || lower.ends_with(".tar.gz");
    if !archive_ok {
        return false;
    }
    for bad in ["alpha", "compatible", "debug", ".md5", ".sha256", ".zst", ".dmg", ".apk"] {
        if lower.contains(bad) {
            return false;
        }
    }
    match kind {
        KernelKind::Mihomo => lower.starts_with("mihomo-"),
        KernelKind::SingBox => lower.starts_with("sing-box-"),
    }
}

/// 自动下载：GitHub latest API → 匹配资产 → 下载（直连失败走 ghfast.top 镜像）→ 解压落盘 → 冒烟。
/// API 不可达时回退到内置固定版本直链（免 API，镜像可达即可下载）。
async fn download_kernel(
    kind: KernelKind,
    proxy_url: Option<&str>,
    cache_dir: &Path,
) -> Option<PathBuf> {
    let (owner, repo) = kind.repo();
    let api = format!("https://api.github.com/repos/{owner}/{repo}/releases/latest");

    let mut builder = reqwest::Client::builder()
        .user_agent("ProxyForge-kernel-resolver")
        .timeout(Duration::from_secs(240));
    if let Some(p) = proxy_url.filter(|s| !s.trim().is_empty()) {
        builder = builder
            .proxy(reqwest::Proxy::all(p).ok()?);
    }
    let client = builder.build().ok()?;

    let (os_kw, arch_kw) = platform_keywords();
    let mut chosen: Option<(String, String)> = None; // (asset_name, url)

    // 直连 API → 镜像 API 两级尝试（15s 短超时，网络不通快速失败）
    for api_attempt in [api.clone(), format!("https://ghfast.top/{api}")] {
        match client
            .get(&api_attempt)
            .timeout(Duration::from_secs(15))
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(release) = resp.json::<serde_json::Value>().await {
                    if let Some(assets) = release.get("assets").and_then(|v| v.as_array()) {
                        for asset in assets {
                            let Some(name) = asset.get("name").and_then(|v| v.as_str()) else {
                                continue;
                            };
                            if asset_matches(kind, name, os_kw, arch_kw) {
                                if let Some(url) =
                                    asset.get("browser_download_url").and_then(|v| v.as_str())
                                {
                                    chosen = Some((name.to_string(), url.to_string()));
                                    break;
                                }
                            }
                        }
                    }
                }
                if chosen.is_some() {
                    break;
                }
            }
            Ok(r) => warn!(status = %r.status(), "kernel release api failed; trying fallback"),
            Err(e) => warn!(error = %e, "kernel release api unreachable; trying fallback"),
        }
    }

    // API 全败 → 内置固定版本直链（免 API，镜像可达即可用）
    if chosen.is_none() {
        let pinned = pinned_release_url(kind, os_kw, arch_kw)?;
        warn!(
            kernel = kind.label(),
            url = %pinned.1,
            "release api unavailable; falling back to pinned version"
        );
        chosen = Some(pinned);
    }

    let (asset_name, url) = chosen?;
    info!(
        kernel = kind.label(),
        asset = %asset_name,
        "downloading kernel from GitHub release"
    );

    // 直连 → ghfast.top 镜像两级尝试
    let mut bytes: Option<Vec<u8>> = None;
    for attempt in [url.clone(), format!("https://ghfast.top/{url}")] {
        match client.get(&attempt).send().await {
            Ok(r) if r.status().is_success() => {
                match r.bytes().await {
                    Ok(b) => {
                        bytes = Some(b.to_vec());
                        break;
                    }
                    Err(e) => warn!(error = %e, "kernel download body read failed"),
                }
            }
            Ok(r) => warn!(status = %r.status(), url = %attempt, "kernel download failed; trying mirror"),
            Err(e) => warn!(error = %e, url = %attempt, "kernel download failed; trying mirror"),
        }
    }
    let bytes = bytes?;

    // 解压出内核二进制
    let bin = extract_binary(kind, &asset_name, &bytes)?;

    // 落盘
    if let Err(e) = std::fs::create_dir_all(cache_dir) {
        warn!(error = %e, "kernel cache dir create failed");
        return None;
    }
    let target = cache_dir.join(kind.canonical_name());
    if let Err(e) = std::fs::write(&target, &bin) {
        warn!(error = %e, "kernel cache write failed");
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
    }

    // 冒烟：跑一次 version，确认可执行
    match tokio::process::Command::new(&target)
        .args(kind.version_args())
        .output()
        .await
    {
        Ok(out) if out.status.success() => {
            let ver = String::from_utf8_lossy(&out.stdout);
            info!(
                kernel = kind.label(),
                version = ver.lines().next().unwrap_or("?").trim(),
                "downloaded kernel smoke test passed"
            );
        }
        Ok(out) => {
            warn!(
                stderr = %String::from_utf8_lossy(&out.stderr),
                "downloaded kernel version check failed; keeping binary anyway"
            );
        }
        Err(e) => warn!(error = %e, "downloaded kernel smoke spawn failed; keeping anyway"),
    }

    Some(target)
}

/// 内置固定版本直链（API 不可达时回退）：与 v0.6.x release 捆绑口径一致，返回 (asset_name, url)
fn pinned_release_url(
    kind: KernelKind,
    os_kw: &str,
    arch_kw: &str,
) -> Option<(String, String)> {
    match kind {
        KernelKind::Mihomo => {
            let ext = if os_kw == "windows" { "zip" } else { "gz" };
            let name = format!("mihomo-{os_kw}-{arch_kw}-v1.19.13.{ext}");
            Some((
                name.clone(),
                format!("https://github.com/MetaCubeX/mihomo/releases/download/v1.19.13/{name}"),
            ))
        }
        KernelKind::SingBox => {
            let ext = if os_kw == "windows" { "zip" } else { "tar.gz" };
            let name = format!("sing-box-1.10.1-{os_kw}-{arch_kw}.{ext}");
            Some((
                name.clone(),
                format!("https://github.com/SagerNet/sing-box/releases/download/v1.10.1/{name}"),
            ))
        }
    }
}

/// 从压缩包提取内核二进制：.gz（mihomo 单文件 gz）/ .zip / .tar.gz（sing-box）
fn extract_binary(kind: KernelKind, asset_name: &str, bytes: &[u8]) -> Option<Vec<u8>> {
    let lower = asset_name.to_lowercase();
    let label = kind.label();

    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        let gz = flate2::read::GzDecoder::new(bytes);
        let mut archive = tar::Archive::new(gz);
        for entry in archive.entries().ok()? {
            let mut entry = entry.ok()?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let path = entry.path().ok()?;
            let fname = path.file_name()?.to_string_lossy().to_lowercase();
            if fname == format!("{label}.exe") || fname == label {
                let mut out = Vec::new();
                entry.read_to_end(&mut out).ok()?;
                return Some(out);
            }
        }
        return None;
    }

    if lower.ends_with(".zip") {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes)).ok()?;
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i).ok()?;
            if entry.is_dir() {
                continue;
            }
            let fname = entry.name().to_lowercase();
            let base = fname.rsplit(['/', '\\']).next().unwrap_or(&fname).to_string();
            if base == format!("{label}.exe") || base == label {
                let mut out = Vec::new();
                entry.read_to_end(&mut out).ok()?;
                return Some(out);
            }
        }
        return None;
    }

    if lower.ends_with(".gz") {
        let mut gz = flate2::read::GzDecoder::new(bytes);
        let mut out = Vec::new();
        gz.read_to_end(&mut out).ok()?;
        return Some(out);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[cfg(unix)]
    fn make_exec(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::write(path, b"#!/bin/sh\n");
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    }

    #[test]
    fn asset_matching_mihomo_rules() {
        let os = "linux";
        let ar = "amd64";
        // 命中：gz 单文件
        assert!(asset_matches(
            KernelKind::Mihomo,
            "mihomo-linux-amd64-v1.19.13.gz",
            os,
            ar
        ));
        // 排除 alpha / compatible
        assert!(!asset_matches(
            KernelKind::Mihomo,
            "mihomo-linux-amd64-alpha-v1.19.13.gz",
            os,
            ar
        ));
        assert!(!asset_matches(
            KernelKind::Mihomo,
            "mihomo-linux-amd64-compatible-v1.19.13.gz",
            os,
            ar
        ));
        // 架构不匹配
        assert!(!asset_matches(
            KernelKind::Mihomo,
            "mihomo-linux-arm64-v1.19.13.gz",
            os,
            ar
        ));
        // Windows zip
        assert!(asset_matches(
            KernelKind::Mihomo,
            "mihomo-windows-amd64-v1.19.13.zip",
            "windows",
            ar
        ));
        // 校验和文件不命中
        assert!(!asset_matches(
            KernelKind::Mihomo,
            "mihomo-linux-amd64-v1.19.13.gz.sha256",
            os,
            ar
        ));
    }

    #[test]
    fn asset_matching_singbox_rules() {
        assert!(asset_matches(
            KernelKind::SingBox,
            "sing-box-1.10.1-linux-amd64.tar.gz",
            "linux",
            "amd64"
        ));
        assert!(asset_matches(
            KernelKind::SingBox,
            "sing-box-1.10.1-windows-amd64.zip",
            "windows",
            "amd64"
        ));
        assert!(!asset_matches(
            KernelKind::SingBox,
            "sing-box-1.10.1-darwin-arm64.tar.gz",
            "linux",
            "amd64"
        ));
        assert!(!asset_matches(
            KernelKind::SingBox,
            "sing-box-1.10.1-linux-amd64.tar.gz.sha256",
            "linux",
            "amd64"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn scan_finds_kernel_bundled_with_proxy_app() {
        let tmp = tempfile::tempdir().unwrap();
        // 模拟 Clash Verge 安装目录结构：<root>/clash-verge/mihomo
        let app_dir = tmp.path().join("clash-verge");
        fs::create_dir_all(&app_dir).unwrap();
        make_exec(&app_dir.join("mihomo"));
        // 同级无关目录不应被下钻：<root>/unrelated/deeper/clash-meta
        let unrelated = tmp.path().join("unrelated").join("deeper");
        fs::create_dir_all(&unrelated).unwrap();
        make_exec(&unrelated.join("clash-meta"));

        let hit = scan_for_kernel(KernelKind::Mihomo, &[tmp.path().to_path_buf()]);
        assert_eq!(hit, Some(app_dir.join("mihomo")));

        // sing-box：Hiddify 目录里的 singbox.exe（unix 上也按名字匹配，仅可执行位要求）
        let hiddify = tmp.path().join("hiddify-next");
        fs::create_dir_all(&hiddify).unwrap();
        make_exec(&hiddify.join("singbox"));
        let hit2 = scan_for_kernel(KernelKind::SingBox, &[tmp.path().to_path_buf()]);
        assert_eq!(hit2, Some(hiddify.join("singbox")));
    }

    #[cfg(unix)]
    #[test]
    fn gz_roundtrip_extract() {
        // 构造一个 gz 压缩的假 mihomo 并解出
        let mut encoder =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        use std::io::Write;
        encoder.write_all(b"fake-mihomo-bin").unwrap();
        let compressed = encoder.finish().unwrap();
        let out = extract_binary(KernelKind::Mihomo, "mihomo-linux-amd64-v1.2.3.gz", &compressed)
            .unwrap();
        assert_eq!(out, b"fake-mihomo-bin");
    }

    #[test]
    fn canonical_name_windows_suffix() {
        if cfg!(windows) {
            assert!(KernelKind::Mihomo.canonical_name().ends_with(".exe"));
        } else {
            assert_eq!(KernelKind::SingBox.canonical_name(), "sing-box");
        }
    }

    /// v0.7.1：本机已有内核时，捆绑副本与缓存副本都应被删除（防重复占盘）
    #[cfg(unix)]
    #[test]
    fn device_kernel_removes_bundled_and_cache_copies() {
        let tmp = tempfile::tempdir().unwrap();
        let bundled = tmp.path().join("mihomo");
        fs::write(&bundled, b"fake bundled mihomo").unwrap();
        let cache_dir = tmp.path().join("data").join("kernels");
        fs::create_dir_all(&cache_dir).unwrap();
        let cached = cache_dir.join("mihomo");
        fs::write(&cached, b"fake cached mihomo").unwrap();

        remove_redundant_kernels(KernelKind::Mihomo, Some(bundled.clone()), &cache_dir);

        assert!(!bundled.exists(), "bundled copy should be removed");
        assert!(!cached.exists(), "cache copy should be removed");
        // 目录本身保留（下次下载复用）
        assert!(cache_dir.is_dir());
    }

    /// v0.7.1：无捆绑副本时仅清理缓存副本，不报错
    #[cfg(unix)]
    #[test]
    fn device_kernel_without_bundled_only_clears_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("data").join("kernels");
        fs::create_dir_all(&cache_dir).unwrap();
        let cached = cache_dir.join("sing-box");
        fs::write(&cached, b"fake cached sing-box").unwrap();

        remove_redundant_kernels(KernelKind::SingBox, None, &cache_dir);

        assert!(!cached.exists());
    }
}
