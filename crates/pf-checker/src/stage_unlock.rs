use async_trait::async_trait;
use futures::future::join_all;
use maxminddb::geoip2;
use pf_core::{CheckContext, CheckStage, CheckedNode, IpType, UnlockFlags, UnlockProbe};
use serde::Deserialize;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::debug;

pub struct NetflixProbe;
pub struct DisneyPlusProbe;
pub struct OpenAiProbe;
pub struct ClaudeProbe;
pub struct GeminiProbe;
pub struct YouTubePremProbe;
pub struct TikTokProbe;
pub struct SpotifyProbe;
pub struct PrimeVideoProbe;
pub struct HboMaxProbe;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
const PROBE_TIMEOUT: Duration = Duration::from_millis(2800);
/// 解锁探针 HTML 响应体读取上限（512 KiB），防止并发抓取大型首页时堆内存暴涨
const MAX_PROBE_BODY_BYTES: usize = 512 * 1024;

async fn read_body_capped(mut resp: reqwest::Response, max_bytes: usize) -> Option<String> {
    let mut buf = Vec::with_capacity(16 * 1024);
    while let Some(chunk) = resp.chunk().await.ok()? {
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
    Some(String::from_utf8(buf).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

#[async_trait]
impl UnlockProbe for NetflixProbe {
    fn flag(&self) -> UnlockFlags {
        UnlockFlags::NETFLIX
    }
    async fn probe(&self, client: &reqwest::Client) -> bool {
        match client
            .get("https://www.netflix.com/title/70143836")
            .header("User-Agent", BROWSER_UA)
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) => resp.status().as_u16() == 200,
            Err(_) => false,
        }
    }
}

#[async_trait]
impl UnlockProbe for DisneyPlusProbe {
    fn flag(&self) -> UnlockFlags {
        UnlockFlags::DISNEY_PLUS
    }
    async fn probe(&self, client: &reqwest::Client) -> bool {
        match client
            .get("https://www.disneyplus.com/")
            .header("User-Agent", BROWSER_UA)
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) => resp.status().is_success(),
            Err(_) => false,
        }
    }
}

#[async_trait]
impl UnlockProbe for OpenAiProbe {
    fn flag(&self) -> UnlockFlags {
        UnlockFlags::OPENAI
    }
    async fn probe(&self, client: &reqwest::Client) -> bool {
        match client
            .get("https://chatgpt.com/cdn-cgi/trace")
            .header("User-Agent", BROWSER_UA)
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(body) = resp.text().await {
                    let loc = parse_cf_trace_field(&body, "loc").unwrap_or_default();
                    !matches!(
                        loc.as_str(),
                        "CN" | "HK" | "MO" | "RU" | "BY" | "IR" | "KP" | "SY" | "CU" | ""
                    )
                } else {
                    false
                }
            }
            _ => false,
        }
    }
}

#[async_trait]
impl UnlockProbe for ClaudeProbe {
    fn flag(&self) -> UnlockFlags {
        UnlockFlags::CLAUDE
    }
    async fn probe(&self, client: &reqwest::Client) -> bool {
        match client
            .get("https://claude.ai/cdn-cgi/trace")
            .header("User-Agent", BROWSER_UA)
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(body) = resp.text().await {
                    let loc = parse_cf_trace_field(&body, "loc").unwrap_or_default();
                    !matches!(
                        loc.as_str(),
                        "AF" | "BY" | "CN" | "CU" | "HK" | "IR" | "KP" | "MO" | "RU" | "SY" | ""
                    )
                } else {
                    false
                }
            }
            _ => false,
        }
    }
}

#[async_trait]
impl UnlockProbe for GeminiProbe {
    fn flag(&self) -> UnlockFlags {
        UnlockFlags::GEMINI
    }
    async fn probe(&self, client: &reqwest::Client) -> bool {
        match client
            .get("https://gemini.google.com/")
            .header("User-Agent", BROWSER_UA)
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Some(body) = read_body_capped(resp, MAX_PROBE_BODY_BYTES).await {
                    !body.contains("Gemini isn't currently supported in your country")
                } else {
                    false
                }
            }
            _ => false,
        }
    }
}

#[async_trait]
impl UnlockProbe for YouTubePremProbe {
    fn flag(&self) -> UnlockFlags {
        UnlockFlags::YOUTUBE_PREM
    }
    async fn probe(&self, client: &reqwest::Client) -> bool {
        match client
            .get("https://www.youtube.com/premium")
            .header("User-Agent", BROWSER_UA)
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Some(body) = read_body_capped(resp, MAX_PROBE_BODY_BYTES).await {
                    !body.contains("YouTube Premium is not available in your country")
                } else {
                    false
                }
            }
            _ => false,
        }
    }
}

#[async_trait]
impl UnlockProbe for TikTokProbe {
    fn flag(&self) -> UnlockFlags {
        UnlockFlags::TIKTOK
    }
    async fn probe(&self, client: &reqwest::Client) -> bool {
        match client
            .get("https://www.tiktok.com/")
            .header("User-Agent", BROWSER_UA)
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Some(body) = read_body_capped(resp, MAX_PROBE_BODY_BYTES).await {
                    body.contains("\"region\":\"") && !body.contains("\"region\":\"CN\"")
                } else {
                    false
                }
            }
            _ => false,
        }
    }
}

#[async_trait]
impl UnlockProbe for SpotifyProbe {
    fn flag(&self) -> UnlockFlags {
        UnlockFlags::SPOTIFY
    }
    async fn probe(&self, client: &reqwest::Client) -> bool {
        match client
            .get("https://www.spotify.com/api/content/v1/country-selector?platform=web&format=json")
            .header("User-Agent", BROWSER_UA)
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let body = read_body_capped(resp, MAX_PROBE_BODY_BYTES).await.unwrap_or_default();
                !body.contains("not available in your country")
            }
            _ => false,
        }
    }
}

#[async_trait]
impl UnlockProbe for PrimeVideoProbe {
    fn flag(&self) -> UnlockFlags {
        UnlockFlags::PRIME_VIDEO
    }
    async fn probe(&self, client: &reqwest::Client) -> bool {
        match client
            .get("https://www.primevideo.com/")
            .header("User-Agent", BROWSER_UA)
            .header("Accept-Language", "en-US,en;q=0.9")
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let body = read_body_capped(resp, MAX_PROBE_BODY_BYTES).await.unwrap_or_default();
                !body.contains("not available in your country")
                    && !body.contains("onthefrontlines")
            }
            _ => false,
        }
    }
}

#[async_trait]
impl UnlockProbe for HboMaxProbe {
    fn flag(&self) -> UnlockFlags {
        UnlockFlags::HBO_MAX
    }
    async fn probe(&self, client: &reqwest::Client) -> bool {
        match client
            .get("https://www.hbomax.com/")
            .header("User-Agent", BROWSER_UA)
            .header("Accept-Language", "en-US,en;q=0.9")
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let body = read_body_capped(resp, MAX_PROBE_BODY_BYTES).await.unwrap_or_default();
                !body.contains("not available in your country")
                    && !body.contains("not currently available")
            }
            _ => false,
        }
    }
}

#[derive(Deserialize)]
struct IdentMeResp {
    ip: Option<String>,
    cc: Option<String>,
    asn: Option<u32>,
    aso: Option<String>,
}

/// L4 阶段：极速并行解锁探针 + 三路出口 IP 回显（ident.me / cf trace / ipify）+ 本地 mmdb 兜底定国别与住宅/机房画像
pub struct UnlockAndGeoStage {
    probes: Vec<Arc<dyn UnlockProbe>>,
    country_reader: Option<Arc<maxminddb::Reader<maxminddb::Mmap>>>,
    asn_reader: Option<Arc<maxminddb::Reader<maxminddb::Mmap>>>,
    enable_ip_risk: bool,
}

impl UnlockAndGeoStage {
    pub fn new(geoip_db_path: Option<&str>, asn_db_path: Option<&str>, enable_ip_risk: bool) -> Self {
        // v0.8.1：使用只读 mmap 映射 GeoLite2 mmdb（零堆分配 / 零 RssAnon 占用，内核可随时回收页缓存）
        let country_reader = geoip_db_path.and_then(|p| {
            maxminddb::Reader::open_mmap(p).ok().map(Arc::new)
        });
        let asn_reader = asn_db_path.and_then(|p| {
            maxminddb::Reader::open_mmap(p).ok().map(Arc::new)
        });
        if country_reader.is_none() {
            debug!("GeoIP mmdb not loaded; relying on online exit-IP GeoIP APIs");
        }

        Self {
            probes: vec![
                Arc::new(NetflixProbe),
                Arc::new(DisneyPlusProbe),
                Arc::new(OpenAiProbe),
                Arc::new(ClaudeProbe),
                Arc::new(GeminiProbe),
                Arc::new(YouTubePremProbe),
                Arc::new(TikTokProbe),
                Arc::new(SpotifyProbe),
                Arc::new(PrimeVideoProbe),
                Arc::new(HboMaxProbe),
            ],
            country_reader,
            asn_reader,
            enable_ip_risk,
        }
    }

    async fn enrich_exit_ip_geo(&self, node: &mut CheckedNode, client: &reqwest::Client, timeout_ms: u64) {
        let dur = Duration::from_millis(timeout_ms.min(2800));

        // 1. 优先 ident.me/json（出口 IP + 国家 + ASN + 组织）
        if let Ok(resp) = client.get("https://ident.me/json").timeout(dur).send().await {
            if let Ok(info) = resp.json::<IdentMeResp>().await {
                if let Some(ip) = info.ip {
                    node.result.exit_ip = Some(ip);
                }
                if let Some(cc) = info.cc.filter(|s| s.len() == 2) {
                    node.result.country_code = Some(cc);
                }
                if let Some(asn) = info.asn {
                    node.result.asn = Some(asn);
                }
                if let Some(aso) = info.aso {
                    node.result.ip_type = classify_ip_type(&aso);
                }
            }
        }

        // 2. 若未拿到出口 IP 或国家码，走 Cloudflare trace（极快、全球 Anycast）
        if node.result.exit_ip.is_none() || node.result.country_code.is_none() {
            if let Ok(resp) = client
                .get("https://cloudflare.com/cdn-cgi/trace")
                .timeout(dur)
                .send()
                .await
            {
                if let Ok(body) = resp.text().await {
                    if node.result.exit_ip.is_none() {
                        node.result.exit_ip = parse_cf_trace_field(&body, "ip");
                    }
                    if node.result.country_code.is_none() {
                        node.result.country_code = parse_cf_trace_field(&body, "loc");
                    }
                }
            }
        }

        // 3. 第三路兜底：api.ipify.org 纯文本取出口 IP
        if node.result.exit_ip.is_none() {
            if let Ok(resp) = client.get("https://api.ipify.org").timeout(dur).send().await {
                if let Ok(ip_txt) = resp.text().await {
                    let ip_clean = ip_txt.trim().to_string();
                    if ip_clean.parse::<IpAddr>().is_ok() {
                        node.result.exit_ip = Some(ip_clean);
                    }
                }
            }
        }

        // 4. N4: 只要拿到了出口 IP，始终用本地 GeoLite2-Country/ASN mmdb 补全国家码、ASN 与 IP 类型
        if let Some(ip_str) = node.result.exit_ip.clone() {
            self.fill_from_local_mmdb(node, &ip_str);
            if self.enable_ip_risk {
                node.result.ip_risk = query_ip_risk(client, &ip_str, dur).await;
            }
        }
    }

    fn fill_from_local_mmdb(&self, node: &mut CheckedNode, ip_str: &str) {
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            return;
        };
        if node.result.country_code.is_none() {
            if let Some(reader) = &self.country_reader {
                if let Ok(country) = reader.lookup::<geoip2::Country>(ip) {
                    if let Some(code) = country.country.and_then(|c| c.iso_code) {
                        node.result.country_code = Some(code.to_string());
                    }
                }
            }
        }
        if node.result.asn.is_none() || node.result.ip_type == IpType::Unknown {
            if let Some(reader) = &self.asn_reader {
                if let Ok(asn_rec) = reader.lookup::<geoip2::Asn>(ip) {
                    if node.result.asn.is_none() {
                        node.result.asn = asn_rec.autonomous_system_number;
                    }
                    if node.result.ip_type == IpType::Unknown {
                        if let Some(org) = asn_rec.autonomous_system_organization {
                            node.result.ip_type = classify_ip_type(org);
                        }
                    }
                }
            }
        }
    }
    /// R7: 用节点 server 地址兜底补国别——先尝试直接解析为 IP，失败则对域名做 DNS 解析取首个地址
    async fn fill_from_server_fallback(&self, node: &mut CheckedNode) {
        let server = node.node.server.trim().to_string();
        if server.is_empty() {
            return;
        }
        let port = node.node.port;
        let ip = if let Ok(ip) = server.parse::<IpAddr>() {
            Some(ip)
        } else {
            tokio::net::lookup_host((server.as_str(), port))
                .await
                .ok()
                .and_then(|mut addrs| addrs.next())
                .map(|sa| sa.ip())
        };
        let Some(ip) = ip else {
            return;
        };
        self.fill_from_local_mmdb(node, &ip.to_string());
        if node.result.country_code.is_some() {
            debug!(
                server = %server,
                country = ?node.result.country_code,
                "R7: country filled from server address fallback"
            );
        }
    }
}

#[async_trait]
impl CheckStage for UnlockAndGeoStage {
    fn stage_name(&self) -> &'static str {
        "L4:unlock-geo"
    }

    async fn check(&self, node: &mut CheckedNode, ctx: &CheckContext) -> bool {
        let Some(client) = &ctx.proxy_client else {
            return true;
        };

        let mut geo_node = node.clone();
        let geo_fut = self.enrich_exit_ip_geo(&mut geo_node, client, ctx.timeout_ms);
        let probes_fut = join_all(self.probes.iter().map(|p| {
            let p = Arc::clone(p);
            async move { (p.flag(), p.probe(client).await) }
        }));

        let (_, probe_results) = tokio::join!(geo_fut, probes_fut);

        node.result.exit_ip = geo_node.result.exit_ip;
        node.result.country_code = geo_node.result.country_code;
        node.result.asn = geo_node.result.asn;
        node.result.ip_type = geo_node.result.ip_type;

        // R7: 出口 IP 三路查询全败且国别仍未知时，用节点 server 地址（IP 或解析域名）
        // 兜底补国别，消灭 🌐UN 残留（注意：此情形标注的是入口而非出口国别）
        if node.result.country_code.is_none() {
            self.fill_from_server_fallback(node).await;
        }

        let mut flags = UnlockFlags::empty();
        for (flag, ok) in probe_results {
            if ok {
                flags.insert(flag);
            }
        }
        node.result.unlocks = flags;
        true
    }
}

fn parse_cf_trace_field(body: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    body.lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn classify_ip_type(org: &str) -> IpType {
    let lower = org.to_lowercase();
    let dc_keywords = [
        "amazon", "aws", "google", "microsoft", "azure", "digitalocean", "vultr",
        "linode", "akamai", "ovh", "hetzner", "oracle", "alibaba", "tencent",
        "cloudflare", "choopa", "contabo", "racknerd", "leaseweb", "datacenter",
        "hosting", "cloud", "vps", "server", "colo", "m247", "packethub",
    ];
    if dc_keywords.iter().any(|kw| lower.contains(kw)) {
        return IpType::Datacenter;
    }
    let mobile_keywords = ["mobile", "wireless", "cellular", "t-mobile", "vodafone", "docomo"];
    if mobile_keywords.iter().any(|kw| lower.contains(kw)) {
        return IpType::Mobile;
    }
    let res_keywords = [
        "telecom", "broadband", "comcast", "verizon", "at&t", "charter", "spectrum",
        "ntt", "kddi", "softbank", "chunghwa", "hkt", "singtel", "starhub", "cable",
        "fiber", "communications",
    ];
    if res_keywords.iter().any(|kw| lower.contains(kw)) {
        return IpType::Residential;
    }
    if lower.trim().is_empty() {
        IpType::Unknown
    } else {
        IpType::Isp
    }
}

/// v0.8.0：Scamalytics IP 欺诈风险分（0-100，越高越危险）
async fn query_ip_risk(client: &reqwest::Client, ip: &str, timeout: Duration) -> Option<u8> {
    let resp = client
        .get(format!("https://scamalytics.com/ip/{ip}"))
        .header("User-Agent", BROWSER_UA)
        .timeout(timeout)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = read_body_capped(resp, MAX_PROBE_BODY_BYTES).await?;
    parse_fraud_score(&body)
}

fn parse_fraud_score(body: &str) -> Option<u8> {
    let tail = body.split("IP Fraud Risk API").nth(1).unwrap_or(body);
    for line in tail.lines().take(12) {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("\"score\"") {
            let rest = rest.trim_start_matches(|c| c == ':' || c == ' ' || c == '"');
            let digits: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !digits.is_empty() {
                return digits.parse::<u8>().ok();
            }
        }
    }
    // 兜底：`Fraud Score: 12` 文本格式
    let lower = body.to_lowercase();
    if let Some(pos) = lower.find("fraud score") {
        let rest = &body[pos + 11..];
        let digits: String = rest
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !digits.is_empty() {
            return digits.parse::<u8>().ok();
        }
    }
    None
}
