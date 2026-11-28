use async_trait::async_trait;
use chrono::Utc;
use pf_core::{CheckContext, CheckStage, CheckedNode};
use std::time::{Duration, Instant};

const FALLBACK_ALIVE_URL: &str = "http://cp.cloudflare.com/generate_204";

/// L2 阶段：双源 204 真实活性与延迟检测（优先主测活地址，失败自动回退 cp.cloudflare.com/generate_204，避免单站点封禁误杀可用节点）
pub struct AliveCheckStage {
    pub test_url: String,
}

impl AliveCheckStage {
    pub fn new(test_url: String) -> Self {
        Self { test_url }
    }

    async fn probe_url(client: &reqwest::Client, url: &str, timeout_ms: u64) -> Option<u32> {
        let start = Instant::now();
        let resp = client
            .get(url)
            .timeout(Duration::from_millis(timeout_ms))
            .send()
            .await
            .ok()?;
        let status = resp.status().as_u16();
        if status == 204 || (200..300).contains(&status) {
            Some(start.elapsed().as_millis() as u32)
        } else {
            None
        }
    }
}

#[async_trait]
impl CheckStage for AliveCheckStage {
    fn stage_name(&self) -> &'static str {
        "L2:proxy-alive"
    }

    async fn check(&self, node: &mut CheckedNode, ctx: &CheckContext) -> bool {
        let Some(client) = &ctx.proxy_client else {
            return false;
        };

        if let Some(ms) = Self::probe_url(client, &self.test_url, ctx.timeout_ms).await {
            node.result.http_latency_ms = Some(ms);
            node.result.checked_at = Some(Utc::now());
            return true;
        }

        if self.test_url != FALLBACK_ALIVE_URL {
            if let Some(ms) =
                Self::probe_url(client, FALLBACK_ALIVE_URL, ctx.timeout_ms.min(2500)).await
            {
                node.result.http_latency_ms = Some(ms);
                node.result.checked_at = Some(Utc::now());
                return true;
            }
        }

        false
    }
}
