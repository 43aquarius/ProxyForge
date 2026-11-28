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

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
const PROBE_TIMEOUT: Duration = Duration::from_millis(2800);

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
                if let Ok(body) = resp.text().await {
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
                if let Ok(body) = resp.text().await {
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
                if let Ok(body) = resp.text().await {
                    body.contains("\"region\":\"") && !body.contains("\"region\":\"CN\"")
                } else {
                    false
                }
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

/// L3 阶段：极速并行解锁探针（2.8s 超时）+ 无频控在线/离线双模 GeoIP & 住宅/机房 IP 识别
pub struct UnlockAndGeoStage {
    probes: Vec<Arc<dyn UnlockProbe>>,
    country_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    asn_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
}

impl UnlockAndGeoStage {
    pub fn new(geoip_db_path: Option<&str>, asn_db_path: Option<&str>) -> Self {
        let country_reader = geoip_db_path.and_then(|p| maxminddb::Reader::open_readfile(p).ok().map(Arc::new));
        let asn_reader = asn_db_path.and_then(|p| maxminddb::Reader::open_readfile(p).ok().map(Arc::new));
        if country_reader.is_none() {
            debug!("GeoIP mmdb not present; using ident.me + cf trace fast online GeoIP");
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
            ],
            country_reader,
            asn_reader,
        }
    }

    async fn enrich_online_geo(&self, node: &mut CheckedNode, client: &reqwest::Client, timeout_ms: u64) {
        let dur = Duration::from_millis(timeout_ms.min(2500));

        // 优先 1：ident.me/json（无 45/min 严格频控，单次返回 IP + 国家码 + ASN + 组织名）
        if let Ok(resp) = client.get("https://ident.me/json").timeout(dur).send().await {
            if let Ok(info) = resp.json::<IdentMeResp>().await {
                node.result.exit_ip = info.ip;
                node.result.country_code = info.cc;
                node.result.asn = info.asn;
                if let Some(aso) = info.aso {
                    node.result.ip_type = classify_ip_type(&aso);
                }
                if node.result.country_code.is_some() {
                    return;
                }
            }
        }

        // 兜底 2：Cloudflare trace + 可选本地 mmdb
        if let Ok(resp) = client
            .get("https://cloudflare.com/cdn-cgi/trace")
            .timeout(dur)
            .send()
            .await
        {
            if let Ok(body) = resp.text().await {
                if let Some(ip) = parse_cf_trace_field(&body, "ip") {
                    let loc = parse_cf_trace_field(&body, "loc");
                    self.enrich_offline_mmdb(node, &ip, loc);
                }
            }
        }
    }

    fn enrich_offline_mmdb(&self, node: &mut CheckedNode, ip_str: &str, cf_loc: Option<String>) {
        node.result.exit_ip = Some(ip_str.to_string());
        let parsed_ip: Option<IpAddr> = ip_str.parse().ok();

        if let (Some(reader), Some(ip)) = (&self.country_reader, parsed_ip) {
            if let Ok(country) = reader.lookup::<geoip2::Country>(ip) {
                if let Some(code) = country.country.and_then(|c| c.iso_code) {
                    node.result.country_code = Some(code.to_string());
                }
            }
        }
        if node.result.country_code.is_none() {
            node.result.country_code = cf_loc;
        }
        if let (Some(reader), Some(ip)) = (&self.asn_reader, parsed_ip) {
            if let Ok(asn_rec) = reader.lookup::<geoip2::Asn>(ip) {
                node.result.asn = asn_rec.autonomous_system_number;
                if let Some(org) = asn_rec.autonomous_system_organization {
                    node.result.ip_type = classify_ip_type(org);
                }
            }
        }
    }
}

#[async_trait]
impl CheckStage for UnlockAndGeoStage {
    fn stage_name(&self) -> &'static str {
        "L3:unlock-geo"
    }

    async fn check(&self, node: &mut CheckedNode, ctx: &CheckContext) -> bool {
        let Some(client) = &ctx.proxy_client else {
            return true;
        };

        // GeoIP 与 7 项解锁探针全并行执行（不再串行等待 GeoIP 完成才跑解锁）
        let mut geo_node = node.clone();
        let geo_fut = self.enrich_online_geo(&mut geo_node, client, ctx.timeout_ms);
        let probes_fut = join_all(self.probes.iter().map(|p| {
            let p = Arc::clone(p);
            async move { (p.flag(), p.probe(client).await) }
        }));

        let (_, probe_results) = tokio::join!(geo_fut, probes_fut);

        node.result.exit_ip = geo_node.result.exit_ip;
        node.result.country_code = geo_node.result.country_code;
        node.result.asn = geo_node.result.asn;
        node.result.ip_type = geo_node.result.ip_type;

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
