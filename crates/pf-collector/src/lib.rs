use async_trait::async_trait;
use chrono::Utc;
use pf_core::{Collector, CoreError, CoreResult, RawPayload};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Copy)]
enum MirrorKind {
    JsDelivrFastly,
    JsDelivrCdn,
    JsDelivrTesting,
    GhFast,
    GhProxyCom,
    GhProxyNet,
    Direct,
}

impl MirrorKind {
    fn label(self) -> &'static str {
        match self {
            Self::JsDelivrFastly => "fastly.jsdelivr.net",
            Self::JsDelivrCdn => "cdn.jsdelivr.net",
            Self::JsDelivrTesting => "testingcf.jsdelivr.net",
            Self::GhFast => "ghfast.top",
            Self::GhProxyCom => "gh-proxy.com",
            Self::GhProxyNet => "ghproxy.net",
            Self::Direct => "direct",
        }
    }

    fn rewrite_raw_url(self, raw_url: &str) -> String {
        let Some(rest) = raw_url.strip_prefix("https://raw.githubusercontent.com/") else {
            return raw_url.to_string();
        };
        let normalized = rest.replace("/refs/heads/", "/");
        let parts: Vec<&str> = normalized.splitn(4, '/').collect();
        if parts.len() != 4 {
            return raw_url.to_string();
        }
        let (owner, repo, branch, path) = (parts[0], parts[1], parts[2], parts[3]);
        match self {
            Self::JsDelivrFastly => {
                format!("https://fastly.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}")
            }
            Self::JsDelivrCdn => {
                format!("https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}")
            }
            Self::JsDelivrTesting => {
                format!("https://testingcf.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}")
            }
            Self::GhFast => format!("https://ghfast.top/{raw_url}"),
            Self::GhProxyCom => format!("https://gh-proxy.com/{raw_url}"),
            Self::GhProxyNet => format!("https://ghproxy.net/{raw_url}"),
            Self::Direct => raw_url.to_string(),
        }
    }
}

const ALL_MIRRORS: &[MirrorKind] = &[
    MirrorKind::JsDelivrFastly,
    MirrorKind::JsDelivrCdn,
    MirrorKind::JsDelivrTesting,
    MirrorKind::GhFast,
    MirrorKind::GhProxyCom,
    MirrorKind::GhProxyNet,
    MirrorKind::Direct,
];

/// 全局缓存竞速胜出的最快 GitHub 镜像（参考 ProxyNodeHub 启动镜像测速）
static FASTEST_MIRROR: OnceLock<MirrorKind> = OnceLock::new();

/// v0.8.0：解析 URL 中的日期占位符（`{Ymd}` / `{Y-m-d}` / `{Ymd-1}` / `{Y-m-d+1}`），
/// 对齐 AutoMergePublicNodes 的动态日期源约定。
static DATE_PLACEHOLDER_RE: OnceLock<Regex> = OnceLock::new();

fn resolve_date_placeholders(url: &str) -> String {
    let re = DATE_PLACEHOLDER_RE
        .get_or_init(|| Regex::new(r"\{(Ymd|Y-m-d)([+-]\d+)?\}").unwrap());
    re.replace_all(url, |caps: &regex::Captures| {
        let offset: i64 = caps
            .get(2)
            .and_then(|m| m.as_str().parse().ok())
            .unwrap_or(0);
        let date = Utc::now() + chrono::Duration::days(offset);
        if &caps[1] == "Ymd" {
            date.format("%Y%m%d").to_string()
        } else {
            date.format("%Y-%m-%d").to_string()
        }
    })
    .to_string()
}

/// v0.8.0：源健康账本——连续失败 N 轮的源自动跳过，7 天后自动复活重试。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SourceHealth {
    #[serde(default)]
    fails: u32,
    #[serde(default)]
    last_failed_at: Option<String>,
}

const SOURCE_HEALTH_FILE: &str = "./data/source_health.json";
const SOURCE_MAX_FAILS: u32 = 3;
const SOURCE_REVIVE_DAYS: i64 = 7;

async fn load_source_health() -> std::collections::HashMap<String, SourceHealth> {
    let raw = tokio::fs::read_to_string(SOURCE_HEALTH_FILE).await.unwrap_or_default();
    serde_json::from_str(&raw).unwrap_or_default()
}

fn source_is_dead(health: Option<&SourceHealth>) -> bool {
    let Some(h) = health else { return false };
    if h.fails < SOURCE_MAX_FAILS {
        return false;
    }
    match h.last_failed_at.as_deref().and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()) {
        Some(ts) => {
            Utc::now() - ts.with_timezone(&Utc) < chrono::Duration::days(SOURCE_REVIVE_DAYS)
        }
        None => true,
    }
}

async fn save_source_health(map: &std::collections::HashMap<String, SourceHealth>) {
    if let Some(parent) = Path::new(SOURCE_HEALTH_FILE).parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    if let Ok(json) = serde_json::to_string_pretty(map) {
        let _ = tokio::fs::write(SOURCE_HEALTH_FILE, json).await;
    }
}

fn build_http_client(proxy_url: Option<&str>) -> reqwest::Client {
    let ua = std::env::var("PF_USER_AGENT").unwrap_or_else(|_| {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36".to_string()
    });
    let mut builder = reqwest::Client::builder()
        .user_agent(ua)
        .timeout(Duration::from_secs(6));

    if let Some(proxy) = proxy_url.filter(|s| !s.trim().is_empty()) {
        if let Ok(p) = reqwest::Proxy::all(proxy) {
            builder = builder.proxy(p);
        }
    }

    builder.build().expect("failed to build reqwest client")
}

/// 并发竞速测试所有 GitHub Raw 镜像，1~2 秒内锁定本地最快可用镜像，彻底消除顺序超时等待
async fn select_fastest_mirror(client: &reqwest::Client, has_proxy: bool) -> MirrorKind {
    if has_proxy {
        return MirrorKind::Direct;
    }
    if let Some(&cached) = FASTEST_MIRROR.get() {
        return cached;
    }

    let probe_raw = "https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/abpwhite.txt";
    let (tx, mut rx) = mpsc::channel::<(MirrorKind, u128)>(ALL_MIRRORS.len());

    for &mirror in ALL_MIRRORS {
        let c = client.clone();
        let tx = tx.clone();
        let url = mirror.rewrite_raw_url(probe_raw);
        tokio::spawn(async move {
            let t0 = Instant::now();
            if let Ok(resp) = c.get(&url).timeout(Duration::from_millis(2500)).send().await {
                if resp.status().is_success() {
                    let _ = tx.send((mirror, t0.elapsed().as_millis())).await;
                }
            }
        });
    }
    drop(tx);

    let winner = match tokio::time::timeout(Duration::from_millis(2800), rx.recv()).await {
        Ok(Some((m, ms))) => {
            info!(mirror = m.label(), latency_ms = ms, "mirror race winner locked");
            m
        }
        _ => {
            debug!("mirror race timed out; defaulting to fastly.jsdelivr.net");
            MirrorKind::JsDelivrFastly
        }
    };

    let _ = FASTEST_MIRROR.set(winner);
    winner
}

/// 单订阅响应体上限（8 MiB）：防止异常巨型文件撑爆峰值堆内存
const MAX_SUB_BODY_BYTES: usize = 8 * 1024 * 1024;

async fn read_text_capped(mut resp: reqwest::Response, max_bytes: usize) -> Result<String, String> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            debug!(content_length = len, max_bytes, "capping oversized subscription body");
        }
    }
    let init_cap = resp
        .content_length()
        .map(|l| (l as usize).min(max_bytes).min(256 * 1024))
        .unwrap_or(16 * 1024);
    let mut buf = Vec::with_capacity(init_cap);
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        if chunk.len() <= remaining {
            buf.extend_from_slice(&chunk);
        } else {
            buf.extend_from_slice(&chunk[..remaining]);
            break;
        }
    }
    Ok(String::from_utf8(buf).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

async fn fetch_text_fast(
    client: &reqwest::Client,
    url: &str,
    has_proxy: bool,
) -> Result<String, String> {
    if has_proxy || !url.starts_with("https://raw.githubusercontent.com/") {
        return match client.get(url).send().await {
            Ok(r) if r.status().is_success() => read_text_capped(r, MAX_SUB_BODY_BYTES).await,
            Ok(r) => Err(format!("HTTP {} ({url})", r.status())),
            Err(e) => Err(format!("{e} ({url})")),
        };
    }

    let primary = select_fastest_mirror(client, has_proxy).await;
    let fallback = match primary {
        MirrorKind::JsDelivrFastly => MirrorKind::GhFast,
        _ => MirrorKind::JsDelivrFastly,
    };

    let mut last_err = String::new();
    for mirror in [primary, fallback] {
        let cand = mirror.rewrite_raw_url(url);
        match client.get(&cand).send().await {
            Ok(resp) if resp.status().is_success() => {
                match read_text_capped(resp, MAX_SUB_BODY_BYTES).await {
                    Ok(text) => {
                        if text.trim().len() >= 20 {
                            return Ok(text);
                        }
                        let preview: String = text.chars().take(80).collect();
                        last_err = format!("empty/short body ({} bytes): {:?} ({cand})", text.len(), preview);
                    }
                    Err(e) => {
                        last_err = format!("body read error: {e} ({cand})");
                    }
                }
            }
            Ok(resp) => {
                if resp.status().as_u16() == 404 {
                    return Err(format!("HTTP 404 ({cand})"));
                }
                last_err = format!("HTTP {} ({cand})", resp.status());
            }
            Err(e) => last_err = format!("{e} ({cand})"),
        }
    }
    Err(last_err)
}

/// 1. 内置高活跃公开节点聚合池（融合 ProxyNodeHub known_repos.json 与 AutoMergePublicNodes sources.list）
const BUILTIN_PUBLIC_SOURCES: &[(&str, &str)] = &[
    // === 高存活率预检精选池 ===
    ("morpheusadam-best", "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt"),
    ("F0rc3Run-best", "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/Best-Results/proxies.txt"),
    ("LalatinaHub-sub", "https://raw.githubusercontent.com/LalatinaHub/LatinaSub/main/result/sub"),
    ("peasoft-meta", "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.meta.yml"),
    ("peasoft-txt", "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt"),
    ("AutoMerge-meta", "https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/list.meta.yml"),
    ("AutoMerge-uri", "https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/list.txt"),
    ("zhangkai-speed", "https://raw.githubusercontent.com/zhangkaiitugithub/passcro/main/speednodes.yaml"),
    ("idtheo-cleanip", "https://raw.githubusercontent.com/idtheo/V2Ray-CleanIPs-Servers/main/star.txt"),
    // === 大规模全协议高产聚合池（VLESS / Trojan / Hysteria2 / SS / VMess）===
    ("SoliSpirit-all", "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt"),
    ("mheidari98-all", "https://raw.githubusercontent.com/mheidari98/.proxy/main/all"),
    ("Surfboard-vless", "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vless"),
    ("Surfboard-trojan", "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/trojan"),
    ("Surfboard-hy2", "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/python/hysteria2"),
    ("mahdibland-sub", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt"),
    ("mahdibland-clash", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge_yaml.yml"),
    ("MatinGhanbari-all", "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt"),
    ("anaer-clash", "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml"),
    ("Au1rxx-v2ray", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt"),
    ("miladtahanian-mix", "https://raw.githubusercontent.com/miladtahanian/Config-Collector/main/mixed_iran.txt"),
    ("lagzian-b64", "https://raw.githubusercontent.com/lagzian/SS-Collector/main/configs/subscription-all.b64"),
    ("mfuu-sub", "https://raw.githubusercontent.com/mfuu/v2ray/main/sub"),
    ("roosterkid-v2ray", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt"),
    ("Vanic24-9PB", "https://raw.githubusercontent.com/Vanic24/VPN/main/9PB"),
    ("snakem982-clash", "https://raw.githubusercontent.com/snakem982/proxypool/main/source/clash-meta-2.yaml"),
    ("zhangdunlong-b64", "https://raw.githubusercontent.com/zhangdunlong/free-v2ray-nodes/main/nodes_base64.txt"),
    ("aiboboxx-sub", "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/sub"),
    ("shaoyouvip-all", "https://raw.githubusercontent.com/shaoyouvip/free/main/all.yaml"),
    ("Pawdroid-sub", "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"),
    ("ripaojiedian-sub", "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub"),
    ("freefq-v2", "https://raw.githubusercontent.com/freefq/free/master/v2"),
    ("mahdibland-eternity", "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity"),
    ("ALIILAPRO-server", "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt"),
    // === v0.7.1 扩容池（21 个经 GitHub API 逐一验证的高产聚合源，2026-12 全部活跃）===
    ("Leon406-v2", "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/v2"),
    ("awesomevpn-clash", "https://raw.githubusercontent.com/awesome-vpn/awesome-vpn/master/clash.yaml"),
    ("awesomevpn-all", "https://raw.githubusercontent.com/awesome-vpn/awesome-vpn/master/all"),
    ("barryfar-base64", "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_base64_Sub.txt"),
    ("radikal-all", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all/configs.txt"),
    ("radikal-clash", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all/clash.yaml"),
    ("dukemehdi-all", "https://raw.githubusercontent.com/DukeMehdi/FreeList-V2ray-Configs/main/Configs/All-DukeMehdi-Configs.txt"),
    ("nyein-all", "https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/All_Configs_Sub.txt"),
    ("aliilapro-sub", "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt"),
    ("mahdibland-b64", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge_base64.txt"),
    ("matin-b64", "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/base64/all_sub.txt"),
    ("v2hive-vmess", "https://raw.githubusercontent.com/cybersecplayground/V2Hive/main/by-protocol/all_vmess.txt"),
    ("v2hive-vless", "https://raw.githubusercontent.com/cybersecplayground/V2Hive/main/by-protocol/all_vless.txt"),
    ("v2hive-ss", "https://raw.githubusercontent.com/cybersecplayground/V2Hive/main/by-protocol/all_ss.txt"),
    ("v2hive-trojan", "https://raw.githubusercontent.com/cybersecplayground/V2Hive/main/by-protocol/all_trojan.txt"),
    ("nostalume-v2ray", "https://raw.githubusercontent.com/nostalume/FreeNodes/main/nodes/v2ray.txt"),
    ("pasimand-config", "https://raw.githubusercontent.com/Pasimand/v2ray-config-agg/main/config.txt"),
    ("nexus-all", "https://raw.githubusercontent.com/ninjastrikers/nexus-nodes/main/configs/all.txt"),
    ("v2go-all", "https://raw.githubusercontent.com/Danialsamadi/v2go/main/AllConfigsSub.txt"),
    ("snakem-v2ray", "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt"),
    ("tgdump-config", "https://raw.githubusercontent.com/electron-v2ray/Telegram-Config-Dumpr/main/config.txt"),
    // === v0.8.0 扩容池（参考 aggregator / AutoMergePublicNodes / subs-check 源清单，2026-12 经镜像验证活跃）===
    ("peasoft-nodes-meta", "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/snippets/nodes.meta.yml"),
    ("peasoft-nodes-yml", "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/snippets/nodes.yml"),
    ("ripaojiedian-clash", "https://raw.githubusercontent.com/ripaojiedian/freenode/main/clash"),
    ("mahdibland-ssaggregator", "https://raw.githubusercontent.com/mahdibland/SSAggregator/master/sub/sub_merge_yaml.yml"),
    ("mahdibland-ss-eternity", "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity"),
    ("Q3dlaXpoaQ-scan", "https://raw.githubusercontent.com/Q3dlaXpoaQ/V2rayN_Clash_Node_Getter/main/APIs/sc0.yaml"),
    ("firefoxmmx2-clash", "https://raw.githubusercontent.com/firefoxmmx2/v2rayshare_subcription/main/subscription/clash_sub.yaml"),
    ("go4sharing-sub", "https://raw.githubusercontent.com/go4sharing/sub/main/sub.yaml"),
    ("actionsfz-all", "https://raw.githubusercontent.com/actionsfz/v2ray/master/all.yaml"),
    ("acymz-v2", "https://raw.githubusercontent.com/acymz/AutoVPN/main/data/V2.txt"),
    ("Ruk1ng001-clash", "https://raw.githubusercontent.com/Ruk1ng001/freeSub/main/clash.yaml"),
    ("free9999-clash1", "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/1/config.yaml?ref_type=heads"),
    ("free9999-clash3", "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/3/config.yaml?ref_type=heads"),
];

pub struct AutoPoolCollector {
    pub name: String,
    client: reqwest::Client,
    has_proxy: bool,
}

impl AutoPoolCollector {
    pub fn new(name: String, proxy_url: Option<&str>) -> Self {
        let has_proxy = proxy_url.is_some_and(|s| !s.trim().is_empty());
        Self {
            name,
            client: build_http_client(proxy_url),
            has_proxy,
        }
    }
}

#[async_trait]
impl Collector for AutoPoolCollector {
    fn name(&self) -> &str {
        &self.name
    }

    async fn fetch(&self, tx: mpsc::Sender<RawPayload>) -> CoreResult<usize> {
        // 先 1~2 秒竞速锁定最快镜像，再全并发拉取
        let _ = select_fastest_mirror(&self.client, self.has_proxy).await;

        // v0.8.0：加载源健康账本，跳过连续失败 >= 3 轮且 7 天内未复活的源
        let health = load_source_health().await;
        let mut skipped = Vec::new();
        let mut sources = Vec::with_capacity(BUILTIN_PUBLIC_SOURCES.len());
        for &(src_name, url) in BUILTIN_PUBLIC_SOURCES {
            if source_is_dead(health.get(src_name)) {
                skipped.push(src_name);
            } else {
                sources.push((src_name, url));
            }
        }
        if !skipped.is_empty() {
            info!(
                skipped = skipped.len(),
                total = BUILTIN_PUBLIC_SOURCES.len(),
                names = ?skipped,
                "auto_pool skipped sources with consecutive failures"
            );
        }

        let health = Arc::new(std::sync::Mutex::new(health));
        let sem = Arc::new(Semaphore::new(6));
        let total_sources = sources.len();
        let mut handles = Vec::with_capacity(total_sources);

        for (src_name, url) in sources {
            let permit = sem.clone().acquire_owned().await.unwrap();
            let client = self.client.clone();
            let tx = tx.clone();
            let has_proxy = self.has_proxy;
            let health = Arc::clone(&health);
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                let url = resolve_date_placeholders(url);
                match fetch_text_fast(&client, &url, has_proxy).await {
                    Ok(content) => {
                        if let Ok(mut map) = health.lock() {
                            map.entry(src_name.to_string())
                                .or_default()
                                .fails = 0;
                        }
                        debug!(source = src_name, bytes = content.len(), "auto_pool fetched source");
                        let _ = tx
                            .send(RawPayload {
                                source_name: format!("pool:{src_name}"),
                                content,
                                fetched_at: Utc::now(),
                            })
                            .await;
                        1usize
                    }
                    Err(e) => {
                        if let Ok(mut map) = health.lock() {
                            let entry = map.entry(src_name.to_string()).or_default();
                            entry.fails = entry.fails.saturating_add(1);
                            entry.last_failed_at = Some(Utc::now().to_rfc3339());
                        }
                        warn!(source = src_name, error = %e, "auto_pool source failed");
                        0usize
                    }
                }
            }));
        }

        let mut ok_count = 0usize;
        for h in handles {
            if let Ok(n) = h.await {
                ok_count += n;
            }
        }
        let snapshot = match health.lock() {
            Ok(mut map) => {
                // 全源失败通常意味着本机断网，而非源全死：清零失败计数，避免集体进冷宫 7 天
                if ok_count == 0 {
                    for h in map.values_mut() {
                        h.fails = 0;
                    }
                }
                Some(map.clone())
            }
            Err(_) => None,
        };
        if let Some(snapshot) = snapshot {
            save_source_health(&snapshot).await;
        }
        info!(
            collector = %self.name,
            succeeded = ok_count,
            total = total_sources,
            skipped = skipped.len(),
            "auto_pool discovery finished"
        );
        Ok(ok_count)
    }
}

/// 2. HTTP 订阅 / 公开聚合列表采集器
pub struct HttpSubCollector {
    pub name: String,
    pub url: String,
    client: reqwest::Client,
    has_proxy: bool,
}

impl HttpSubCollector {
    pub fn new(name: String, url: String, proxy_url: Option<&str>) -> Self {
        let has_proxy = proxy_url.is_some_and(|s| !s.trim().is_empty());
        Self {
            name,
            url,
            client: build_http_client(proxy_url),
            has_proxy,
        }
    }
}

#[async_trait]
impl Collector for HttpSubCollector {
    fn name(&self) -> &str {
        &self.name
    }

    async fn fetch(&self, tx: mpsc::Sender<RawPayload>) -> CoreResult<usize> {
        let url = resolve_date_placeholders(&self.url);
        let content = fetch_text_fast(&self.client, &url, self.has_proxy)
            .await
            .map_err(|e| CoreError::Collector {
                source_name: self.name.clone(),
                message: e,
            })?;

        let _ = tx
            .send(RawPayload {
                source_name: self.name.clone(),
                content,
                fetched_at: Utc::now(),
            })
            .await;
        Ok(1)
    }
}

/// 3. 网页模糊抓取采集器
pub struct WebFuzzCollector {
    pub name: String,
    pub url: String,
    client: reqwest::Client,
    has_proxy: bool,
}

impl WebFuzzCollector {
    pub fn new(name: String, url: String, proxy_url: Option<&str>) -> Self {
        let has_proxy = proxy_url.is_some_and(|s| !s.trim().is_empty());
        Self {
            name,
            url,
            client: build_http_client(proxy_url),
            has_proxy,
        }
    }
}

#[async_trait]
impl Collector for WebFuzzCollector {
    fn name(&self) -> &str {
        &self.name
    }

    async fn fetch(&self, tx: mpsc::Sender<RawPayload>) -> CoreResult<usize> {
        let page_url = resolve_date_placeholders(&self.url);
        let page = fetch_text_fast(&self.client, &page_url, self.has_proxy)
            .await
            .map_err(|e| CoreError::Collector {
                source_name: self.name.clone(),
                message: e,
            })?;

        let uri_re = Regex::new(
            r#"(?i)(?:vmess|vless|trojan|ss|hy2|hysteria2|tuic|socks5)://[^\s<>&"']+"#,
        )
        .unwrap();
        // 宽松订阅链接（sub/clash/v2ray 等关键词）
        let sub_url_re = Regex::new(
            r#"https?://[^\s<>"']+(?:sub|clash|v2ray|node|yaml|yml|txt|b64)[^\s<>"']*"#,
        )
        .unwrap();
        // aggregator 风格：v2board 订阅 API / link 短链 / sub 短链
        let sub_api_re = Regex::new(
            r#"https?://[^\s<>"'&]+(?:(?:/index\.php)?/api/v1/client/subscribe\?token=[A-Za-z0-9]{16,32}|/link/[A-Za-z0-9]+\?(?:sub|mu|clash)=\d|/(?:s|sub)/[A-Za-z0-9]{32})"#,
        )
        .unwrap();
        // Surge/Clash 托管配置头：# !MANAGED-CONFIG https://...
        let managed_re = Regex::new(
            r#"(?m)^#\s*(?:!MANAGED-CONFIG|订阅链接)\s+(https?://\S+)"#,
        )
        .unwrap();

        let mut sent = 0usize;
        let direct: Vec<&str> = uri_re.find_iter(&page).map(|m| m.as_str()).collect();
        if !direct.is_empty() {
            let _ = tx
                .send(RawPayload {
                    source_name: self.name.clone(),
                    content: direct.join("\n"),
                    fetched_at: Utc::now(),
                })
                .await;
            sent += 1;
        }

        let mut seen = HashSet::new();
        let mut candidates: Vec<String> = Vec::new();
        for re in [&sub_url_re, &sub_api_re] {
            for m in re.find_iter(&page) {
                let u = m
                    .as_str()
                    .replace("&amp;", "&")
                    .trim_end_matches(&['.', ',', ')', ']', '"', '\''][..])
                    .to_string();
                if seen.insert(u.clone()) {
                    candidates.push(u);
                }
            }
        }
        for caps in managed_re.captures_iter(&page) {
            if let Some(u) = caps.get(1) {
                let u = u.as_str().trim().to_string();
                if seen.insert(u.clone()) {
                    candidates.push(u);
                }
            }
        }

        for u in candidates.into_iter().take(16) {
            let u = resolve_date_placeholders(&u);
            if let Ok(body) = fetch_text_fast(&self.client, &u, self.has_proxy).await {
                let _ = tx
                    .send(RawPayload {
                        source_name: format!("{}:sub", self.name),
                        content: body,
                        fetched_at: Utc::now(),
                    })
                    .await;
                sent += 1;
            }
        }
        Ok(sent)
    }
}

/// 4. Telegram 公开频道多页爬虫
pub struct TelegramCollector {
    pub name: String,
    pub channel: String,
    pub max_pages: usize,
    client: reqwest::Client,
    has_proxy: bool,
}

impl TelegramCollector {
    pub fn new(name: String, channel: String, max_pages: usize, proxy_url: Option<&str>) -> Self {
        let has_proxy = proxy_url.is_some_and(|s| !s.trim().is_empty());
        Self {
            name,
            channel,
            max_pages: max_pages.max(1),
            client: build_http_client(proxy_url),
            has_proxy,
        }
    }
}

#[async_trait]
impl Collector for TelegramCollector {
    fn name(&self) -> &str {
        &self.name
    }

    async fn fetch(&self, tx: mpsc::Sender<RawPayload>) -> CoreResult<usize> {
        let uri_re = Regex::new(
            r#"(?i)(?:vmess|vless|trojan|ss|hy2|hysteria2|tuic|socks5)://[^\s<>&"']+"#,
        )
        .unwrap();
        let sub_re = Regex::new(
            r#"https?://[^\s<>"']+(?:sub|clash|v2ray|node|yaml|yml|txt)[^\s<>"']*"#,
        )
        .unwrap();
        // v0.8.0：补齐 aggregator 的 v2board 订阅 API / 短链识别，显著提升频道订阅发现率
        let sub_api_re = Regex::new(
            r#"https?://[^\s<>"'&]+(?:(?:/index\.php)?/api/v1/client/subscribe\?token=[A-Za-z0-9]{16,32}|/link/[A-Za-z0-9]+\?(?:sub|mu|clash)=\d|/(?:s|sub)/[A-Za-z0-9]{32})"#,
        )
        .unwrap();
        let before_re = Regex::new(r#"data-before="(\d+)""#).unwrap();

        let mut extracted_uris = Vec::new();
        let mut discovered_subs = HashSet::new();
        let mut next_before: Option<String> = None;

        for page in 0..self.max_pages {
            let url = match &next_before {
                Some(b) => format!("https://t.me/s/{}?before={b}", self.channel),
                None => format!("https://t.me/s/{}", self.channel),
            };

            let resp = self
                .client
                .get(&url)
                .send()
                .await
                .map_err(|e| CoreError::Collector {
                    source_name: self.name.clone(),
                    message: e.to_string(),
                })?;

            if !resp.status().is_success() {
                if page == 0 {
                    return Err(CoreError::Collector {
                        source_name: self.name.clone(),
                        message: format!("HTTP {}", resp.status()),
                    });
                }
                break;
            }

            let html = resp.text().await.map_err(|e| CoreError::Collector {
                source_name: self.name.clone(),
                message: e.to_string(),
            })?;

            for m in uri_re.find_iter(&html) {
                extracted_uris.push(m.as_str().to_string());
            }
            for m in sub_re.find_iter(&html) {
                let u = m.as_str();
                if !u.contains("t.me/") && !u.contains("telegram.org") {
                    discovered_subs.insert(u.to_string());
                }
            }
            for m in sub_api_re.find_iter(&html) {
                let u = m.as_str();
                if !u.contains("t.me/") && !u.contains("telegram.org") {
                    discovered_subs.insert(u.to_string());
                }
            }

            next_before = before_re
                .captures(&html)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string());
            if next_before.is_none() {
                break;
            }
        }

        let mut total_sent = 0usize;
        if !extracted_uris.is_empty() {
            let _ = tx
                .send(RawPayload {
                    source_name: self.name.clone(),
                    content: extracted_uris.join("\n"),
                    fetched_at: Utc::now(),
                })
                .await;
            total_sent += extracted_uris.len();
        }

        for sub_url in discovered_subs.into_iter().take(6) {
            let sub_url = resolve_date_placeholders(&sub_url);
            if let Ok(body) = fetch_text_fast(&self.client, &sub_url, self.has_proxy).await {
                let _ = tx
                    .send(RawPayload {
                        source_name: format!("{}:sub", self.name),
                        content: body,
                        fetched_at: Utc::now(),
                    })
                    .await;
                total_sent += 1;
            }
        }

        Ok(total_sent)
    }
}

/// 5. GitHub 活跃节点仓库自动发现采集器（并行探测 + 本地特征缓存，参考 ProxyNodeHub features.json）
pub struct GithubSearchCollector {
    pub name: String,
    pub query: String,
    pub max_repos: usize,
    pub token_env: Option<String>,
    client: reqwest::Client,
    has_proxy: bool,
}

#[derive(Deserialize)]
struct GhSearchResponse {
    #[serde(default)]
    items: Vec<GhRepo>,
}

#[derive(Deserialize)]
struct GhRepo {
    full_name: String,
    #[serde(default = "default_branch")]
    default_branch: String,
    #[serde(default)]
    pushed_at: Option<String>,
}

fn default_branch() -> String {
    "main".to_string()
}

#[derive(Deserialize)]
struct GhContentEntry {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    size: u64,
    download_url: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct DiscoveredCache {
    #[serde(default)]
    discovered_at: Option<String>,
    urls: Vec<String>,
}

fn is_blacklisted_url(url: &str) -> bool {
    let lower = url.to_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    let bad_words = ["bad", "dead", "block", "blacklist", "fail", "invalid", "error", "test", "sample", "example"];
    bad_words.iter().any(|bw| fname.contains(bw))
}

const CACHE_FILE: &str = "./data/discovered_sources.json";

const TOOL_FILE_PATTERNS: &[&str] = &[
    "main.go",
    "dockerfile",
    "makefile",
    "docker-compose.yml",
    "package.json",
    "setup.py",
    "cmakelists.txt",
    "cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
];

const COMMON_SUB_PATHS: &[&str] = &[
    "sub",
    "base64.txt",
    "v2ray.txt",
    "nodes.txt",
    "clash.yaml",
    "output/v2ray-base64.txt",
    "output/clash.yaml",
    "result/sub",
];

impl GithubSearchCollector {
    pub fn new(
        name: String,
        query: String,
        max_repos: usize,
        token_env: Option<String>,
        proxy_url: Option<&str>,
    ) -> Self {
        let has_proxy = proxy_url.is_some_and(|s| !s.trim().is_empty());
        Self {
            name,
            query,
            max_repos: max_repos.clamp(1, 20),
            token_env,
            client: build_http_client(proxy_url),
            has_proxy,
        }
    }

    fn auth_token(&self) -> Option<String> {
        self.token_env
            .as_deref()
            .and_then(|k| std::env::var(k).ok())
            .filter(|v| !v.trim().is_empty())
    }

    fn is_candidate_sub_file(entry: &GhContentEntry) -> bool {
        if entry.kind != "file" || entry.size == 0 || entry.size > 2 * 1024 * 1024 {
            return false;
        }
        let lower = entry.name.to_lowercase();
        if matches!(
            lower.as_str(),
            "readme.md" | "license" | "license.md" | "requirements.txt" | "go.mod" | "cargo.toml"
        ) || lower.ends_with(".py")
            || lower.ends_with(".go")
            || lower.ends_with(".rs")
            || lower.ends_with(".js")
            || lower.ends_with(".sh")
            || lower.ends_with(".png")
            || lower.ends_with(".jpg")
        {
            return false;
        }

        // P1-9: 文件名黑名单，彻底避免抓取 bad_nodes.txt / dead / blacklist 等坏节点列表
        let bad_words = ["bad", "dead", "block", "blacklist", "fail", "invalid", "error", "test", "sample", "example"];
        if bad_words.iter().any(|bw| lower.contains(bw)) {
            return false;
        }
        let name_hit = [
            "sub", "node", "clash", "v2ray", "free", "proxy", "list", "merge", "all", "mix",
            "meta", "sing",
        ]
        .iter()
        .any(|kw| lower.contains(kw));
        let ext_hit = lower.ends_with(".txt")
            || lower.ends_with(".yaml")
            || lower.ends_with(".yml")
            || !lower.contains('.');

        name_hit && ext_hit
    }
}

#[async_trait]
impl Collector for GithubSearchCollector {
    fn name(&self) -> &str {
        &self.name
    }

    async fn fetch(&self, tx: mpsc::Sender<RawPayload>) -> CoreResult<usize> {
        let mut fetched_files = 0usize;
        let mut discovered_urls: Vec<String> = Vec::new();

        // L1: 先并发拉取本地特征缓存里已验证的发现源（秒级命中，免 GitHub API 限流）
        if let Ok(raw_cache) = tokio::fs::read_to_string(CACHE_FILE).await {
            if let Ok(cache) = serde_json::from_str::<DiscoveredCache>(&raw_cache) {
                // N3: 缓存超过 7 天强制忽略并重新发现，且所有缓存 URL 同样过坏文件黑名单
                let fresh = cache
                    .discovered_at
                    .as_deref()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| (Utc::now() - dt.with_timezone(&Utc)) < chrono::Duration::days(7))
                    .unwrap_or(false);
                if fresh {
                    let cache_sem = Arc::new(Semaphore::new(4));
                    let mut handles = Vec::new();
                    for url in cache
                        .urls
                        .into_iter()
                        .filter(|u| !is_blacklisted_url(u))
                        .take(12)
                    {
                    let permit = cache_sem.clone().acquire_owned().await.unwrap();
                    let c = self.client.clone();
                    let tx = tx.clone();
                    let has_proxy = self.has_proxy;
                    handles.push(tokio::spawn(async move {
                        let _permit = permit;
                        if let Ok(content) = fetch_text_fast(&c, &url, has_proxy).await {
                            let _ = tx
                                .send(RawPayload {
                                    source_name: "gh-cache".into(),
                                    content,
                                    fetched_at: Utc::now(),
                                })
                                .await;
                            Some(url)
                        } else {
                            None
                        }
                    }));
                }
                    for h in handles {
                        if let Ok(Some(u)) = h.await {
                            discovered_urls.push(u);
                            fetched_files += 1;
                        }
                    }
                } else {
                    info!("discovered_sources.json expired (>7d) or legacy format; forcing fresh GitHub discovery");
                }
            }
        }

        // L2: GitHub API 发现新活跃仓库（并行检查各仓库）
        let token = self.auth_token();
        let search_url = url::Url::parse_with_params(
            "https://api.github.com/search/repositories",
            &[
                ("q", self.query.as_str()),
                ("sort", "updated"),
                ("order", "desc"),
                ("per_page", &self.max_repos.to_string()),
            ],
        )
        .map_err(|e| CoreError::Collector {
            source_name: self.name.clone(),
            message: e.to_string(),
        })?;

        let mut req = self
            .client
            .get(search_url)
            .header("Accept", "application/vnd.github+json");
        if let Some(t) = &token {
            req = req.bearer_auth(t);
        }

        let resp = match req.send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                if fetched_files > 0 {
                    return Ok(fetched_files);
                }
                return Err(CoreError::Collector {
                    source_name: self.name.clone(),
                    message: format!("GitHub search HTTP {}", r.status()),
                });
            }
            Err(e) => {
                if fetched_files > 0 {
                    return Ok(fetched_files);
                }
                return Err(CoreError::Collector {
                    source_name: self.name.clone(),
                    message: e.to_string(),
                });
            }
        };

        let search: GhSearchResponse = resp.json().await.map_err(|e| CoreError::Collector {
            source_name: self.name.clone(),
            message: e.to_string(),
        })?;

        info!(
            collector = %self.name,
            repos = search.items.len(),
            "discovered active GitHub repositories"
        );

        let sem = Arc::new(Semaphore::new(6));
        let mut handles = Vec::new();
        let cutoff = Utc::now() - chrono::Duration::days(30);
        for repo in search.items {
            // P1-9: 过滤超过 30 天未更新的僵尸仓库
            if let Some(ref ts) = repo.pushed_at {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts) {
                    if dt.with_timezone(&Utc) < cutoff {
                        debug!(repo = %repo.full_name, pushed_at = %ts, "skipping stale repo (>30d)");
                        continue;
                    }
                }
            }
            let permit = sem.clone().acquire_owned().await.unwrap();
            let client = self.client.clone();
            let tx = tx.clone();
            let token = token.clone();
            let has_proxy = self.has_proxy;
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                let mut urls_found = Vec::new();
                let contents_url = format!("https://api.github.com/repos/{}/contents", repo.full_name);
                let mut creq = client
                    .get(&contents_url)
                    .header("Accept", "application/vnd.github+json");
                if let Some(t) = &token {
                    creq = creq.bearer_auth(t);
                }

                if let Ok(cresp) = creq.send().await {
                    if cresp.status().is_success() {
                        if let Ok(entries) = cresp.json::<Vec<GhContentEntry>>().await {
                            let tool_hits = entries
                                .iter()
                                .filter(|e| TOOL_FILE_PATTERNS.contains(&e.name.to_lowercase().as_str()))
                                .count();
                            if tool_hits >= 2 {
                                return urls_found;
                            }
                            for entry in entries {
                                if urls_found.len() >= 2 {
                                    break;
                                }
                                if !Self::is_candidate_sub_file(&entry) {
                                    continue;
                                }
                                let Some(dl_url) = entry.download_url else {
                                    continue;
                                };
                                if let Ok(content) = fetch_text_fast(&client, &dl_url, has_proxy).await {
                                    let _ = tx
                                        .send(RawPayload {
                                            source_name: format!("gh:{}/{}", repo.full_name, entry.name),
                                            content,
                                            fetched_at: Utc::now(),
                                        })
                                        .await;
                                    urls_found.push(dl_url);
                                }
                            }
                        }
                    }
                }

                if urls_found.is_empty() {
                    for path in COMMON_SUB_PATHS.iter().take(4) {
                        let raw_url = format!(
                            "https://raw.githubusercontent.com/{}/{}/{}",
                            repo.full_name, repo.default_branch, path
                        );
                        if let Ok(content) = fetch_text_fast(&client, &raw_url, has_proxy).await {
                            let _ = tx
                                .send(RawPayload {
                                    source_name: format!("gh:{}/{}", repo.full_name, path),
                                    content,
                                    fetched_at: Utc::now(),
                                })
                                .await;
                            urls_found.push(raw_url);
                            break;
                        }
                    }
                }
                urls_found
            }));
        }

        for h in handles {
            if let Ok(found) = h.await {
                fetched_files += found.len();
                discovered_urls.extend(found);
            }
        }

        // 持久化新发现的有效源到 ./data/discovered_sources.json
        if !discovered_urls.is_empty() {
            let unique: Vec<String> = discovered_urls
                .into_iter()
                .collect::<HashSet<_>>()
                .into_iter()
                .take(24)
                .collect();
            if let Some(parent) = Path::new(CACHE_FILE).parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            if let Ok(json_str) = serde_json::to_string_pretty(&DiscoveredCache { discovered_at: Some(Utc::now().to_rfc3339()), urls: unique }) {
                let _ = tokio::fs::write(CACHE_FILE, json_str).await;
            }
        }

        Ok(fetched_files)
    }
}


/// 6. 远程订阅清单采集器：每行一个订阅 URL，支持 `#` 注释 / `!` 国内不可达标记 /
/// `+date` 日期源 / `*` 子清单 / `EOF` 终止，参考 AutoMergePublicNodes sources.list 约定。
pub struct RemoteListCollector {
    pub name: String,
    pub url: String,
    pub max_subs: usize,
    client: reqwest::Client,
    has_proxy: bool,
}

impl RemoteListCollector {
    pub fn new(name: String, url: String, max_subs: usize, proxy_url: Option<&str>) -> Self {
        let has_proxy = proxy_url.is_some_and(|s| !s.trim().is_empty());
        Self {
            name,
            url,
            max_subs: max_subs.clamp(1, 100),
            client: build_http_client(proxy_url),
            has_proxy,
        }
    }
}

fn parse_remote_list(text: &str) -> (Vec<String>, Vec<String>) {
    let mut subs = Vec::new();
    let mut nested = Vec::new();
    for line in text.lines() {
        let raw = line.trim();
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        if raw.eq_ignore_ascii_case("EOF") {
            break;
        }
        let mut url = raw;
        // `!` 表示国内不可直连（仍交给镜像/代理拉取），仅去掉标记
        if let Some(rest) = url.strip_prefix('!') {
            url = rest.trim_start();
        }
        // `+date` 表示 URL 带动态日期
        if let Some(rest) = url.strip_prefix("+date ") {
            url = rest.trim_start();
        } else if let Some(rest) = url.strip_prefix("+date") {
            url = rest.trim_start();
        }
        let mut is_list = false;
        if let Some(rest) = url.strip_prefix('*') {
            is_list = true;
            url = rest.trim_start();
        }
        // 取首个空白前的 URL，并去掉 `#max=...` / 备注片段
        let url_part = url.split_whitespace().next().unwrap_or("");
        let url_part = url_part.split('#').next().unwrap_or("").replace("&amp;", "&");
        if url_part.starts_with("http://") || url_part.starts_with("https://") {
            if is_list {
                nested.push(url_part.to_string());
            } else {
                subs.push(url_part.to_string());
            }
        }
    }
    (subs, nested)
}

#[async_trait]
impl Collector for RemoteListCollector {
    fn name(&self) -> &str {
        &self.name
    }

    async fn fetch(&self, tx: mpsc::Sender<RawPayload>) -> CoreResult<usize> {
        let list_url = resolve_date_placeholders(&self.url);
        let text = fetch_text_fast(&self.client, &list_url, self.has_proxy)
            .await
            .map_err(|e| CoreError::Collector {
                source_name: self.name.clone(),
                message: e,
            })?;
        let (mut subs, nested) = parse_remote_list(&text);

        // 展开一层子清单（`*` 标记），扩大订阅发现面
        for list in nested.into_iter().take(4) {
            if subs.len() >= self.max_subs {
                break;
            }
            let list = resolve_date_placeholders(&list);
            if let Ok(body) = fetch_text_fast(&self.client, &list, self.has_proxy).await {
                let (more, _) = parse_remote_list(&body);
                subs.extend(more);
            }
        }
        subs.truncate(self.max_subs);

        // 去重保序
        let mut seen = HashSet::new();
        let subs: Vec<String> = subs
            .into_iter()
            .filter(|u| seen.insert(u.clone()))
            .collect();

        let sem = Arc::new(Semaphore::new(8));
        let mut handles = Vec::with_capacity(subs.len());
        for (idx, sub_url) in subs.into_iter().enumerate() {
            let permit = sem.clone().acquire_owned().await.unwrap();
            let client = self.client.clone();
            let tx = tx.clone();
            let has_proxy = self.has_proxy;
            let src_name = self.name.clone();
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                let sub_url = resolve_date_placeholders(&sub_url);
                match fetch_text_fast(&client, &sub_url, has_proxy).await {
                    Ok(content) => {
                        let _ = tx
                            .send(RawPayload {
                                source_name: format!("{src_name}:{idx}"),
                                content,
                                fetched_at: Utc::now(),
                            })
                            .await;
                        1usize
                    }
                    Err(e) => {
                        warn!(source = %src_name, url = %sub_url, error = %e, "remote_list item failed");
                        0usize
                    }
                }
            }));
        }
        let mut sent = 0usize;
        for h in handles {
            if let Ok(n) = h.await {
                sent += n;
            }
        }
        info!(collector = %self.name, fetched = sent, "remote_list discovery finished");
        Ok(sent)
    }
}

/// P1-5: 启动检测 GeoLite2-Country.mmdb / GeoLite2-ASN.mmdb，缺失时复用竞速镜像自动下载
pub async fn ensure_geoip_databases(
    country_path: Option<&str>,
    asn_path: Option<&str>,
    proxy_url: Option<&str>,
) {
    let tasks = [
        (
            country_path,
            "https://raw.githubusercontent.com/P3TERX/GeoLite.mmdb/download/GeoLite2-Country.mmdb",
        ),
        (
            asn_path,
            "https://raw.githubusercontent.com/P3TERX/GeoLite.mmdb/download/GeoLite2-ASN.mmdb",
        ),
    ];

    let has_proxy = proxy_url.is_some_and(|s| !s.trim().is_empty());
    let mut client_opt: Option<reqwest::Client> = None;

    for (path_opt, raw_url) in tasks {
        let Some(path_str) = path_opt else { continue };
        let path = Path::new(path_str);
        if let Ok(meta) = std::fs::metadata(path) {
            if let Ok(modified) = meta.modified() {
                if modified.elapsed().map(|d| d < Duration::from_secs(7 * 86400)).unwrap_or(false) {
                    continue;
                }
            } else {
                continue;
            }
        }

        info!(path = %path.display(), "GeoLite2 mmdb missing; downloading via fastest mirror...");
        let client = client_opt.get_or_insert_with(|| {
            let ua = std::env::var("PF_USER_AGENT").unwrap_or_else(|_| {
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36".to_string()
            });
            let mut b = reqwest::Client::builder()
                .user_agent(ua)
                .timeout(Duration::from_secs(25));
            if let Some(p) = proxy_url.filter(|s| !s.trim().is_empty()) {
                if let Ok(proxy) = reqwest::Proxy::all(p) {
                    b = b.proxy(proxy);
                }
            }
            b.build().expect("build mmdb client")
        });

        let primary = select_fastest_mirror(client, has_proxy).await;
        let mirrors = if has_proxy {
            vec![MirrorKind::Direct]
        } else {
            vec![primary, MirrorKind::GhFast, MirrorKind::JsDelivrFastly, MirrorKind::Direct]
        };

        let mut ok = false;
        let mut last_err = String::new();
        for m in mirrors {
            let url = m.rewrite_raw_url(raw_url);
            match client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(bytes) = resp.bytes().await {
                        if bytes.len() > 100_000 {
                            if let Some(parent) = path.parent() {
                                let _ = tokio::fs::create_dir_all(parent).await;
                            }
                            if tokio::fs::write(path, &bytes).await.is_ok() {
                                info!(path = %path.display(), bytes = bytes.len(), mirror = m.label(), "downloaded GeoLite2 mmdb successfully");
                                ok = true;
                                break;
                            }
                        }
                    }
                }
                Ok(r) => last_err = format!("HTTP {} ({url})", r.status()),
                Err(e) => last_err = format!("{e} ({url})"),
            }
        }
        if !ok {
            warn!(path = %path.display(), error = %last_err, "failed to auto-download GeoLite2 mmdb; falling back to online GeoIP");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_remote_list_markers_and_eof() {
        let text = "# 注释\nhttps://a.example.com/sub\n!https://b.example.com/clash\n\
                    +date https://c.example.com/{Ymd}.txt\n*https://list.example.com/all\n\
                    EOF\nhttps://ignored.example.com/sub\n";
        let (subs, nested) = parse_remote_list(text);
        assert_eq!(subs.len(), 3);
        assert_eq!(nested.len(), 1);
        assert!(subs[0].contains("a.example.com"));
        assert!(subs[1].starts_with("https://b.example.com"));
        assert!(subs[2].contains("{Ymd}.txt"));
        assert!(nested[0].contains("list.example.com"));
    }

    #[test]
    fn resolve_date_placeholders_produces_concrete_dates() {
        let resolved = resolve_date_placeholders("https://x.example.com/{Ymd}/{Y-m-d-1}.txt");
        assert!(!resolved.contains('{'));
        assert!(resolved.contains("https://x.example.com/"));
        assert_eq!(resolved.matches('/').count(), 4);
    }
}
