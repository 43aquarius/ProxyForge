use async_trait::async_trait;
use futures::StreamExt;
use pf_core::{CheckContext, CheckStage, CheckedNode};
use std::time::{Duration, Instant};

const FALLBACK_SPEED_URL: &str = "https://cachefly.cachefly.net/10mb.test";

/// v0.8.0：内置测速地址池（均为大文件/可指定字节数，按节点哈希分散选择，避免单源被屏蔽）
const DEFAULT_SPEED_POOL: &[&str] = &[
    "https://speed.cloudflare.com/__down?bytes=8388608",
    "https://cachefly.cachefly.net/10mb.test",
    "https://proof.ovh.net/files/1Gb.dat",
    "https://speedtest.tele2.net/1GB.zip",
    "https://speedtest-sgp1.digitalocean.com/1000mb.test",
    "https://hnd-jp-ping.vultr.com/vultr.com.1000MB.bin",
    "https://ash-speed.hetzner.com/1GB.bin",
    "https://lax.download.datapacket.com/1000mb.bin",
];

/// L3 阶段：限时限量流式下载测速（带备用测速源与地址池）
/// 当 min_speed_mbps <= 0.0 时，不丢弃已通过 L2 204 测活的可用节点，仅记录实测带宽用于排序
pub struct SpeedTestStage {
    pub speed_url: String,
    pub min_speed_mbps: f32,
    pub max_bytes: usize,
    pub max_duration: Duration,
    /// 非空时优先随机选用；为空时用 [speed_url] + 内置池
    pub speed_pool: Vec<String>,
}

impl SpeedTestStage {
    pub fn new(
        speed_url: String,
        min_speed_mbps: f32,
        max_bytes: usize,
        max_duration: Duration,
        extra_pool: Vec<String>,
    ) -> Self {
        let mut pool: Vec<String> = Vec::new();
        if extra_pool.is_empty() {
            pool.push(speed_url.clone());
            for u in DEFAULT_SPEED_POOL {
                pool.push((*u).to_string());
            }
        } else {
            pool.extend(extra_pool);
        }
        pool.dedup();
        Self {
            speed_url,
            min_speed_mbps,
            max_bytes,
            max_duration,
            speed_pool: pool,
        }
    }

    fn pick_speed_url(&self, node: &CheckedNode) -> String {
        if self.speed_pool.is_empty() {
            return self.speed_url.clone();
        }
        // 用 server+port 做稳定散列，同节点每轮选同一测速源，避免结果抖动
        let mut h: u64 = 1469598103934665603;
        for b in node.node.server.bytes().chain(node.node.port.to_be_bytes()) {
            h ^= b as u64;
            h = h.wrapping_mul(1099511628211);
        }
        self.speed_pool[(h as usize) % self.speed_pool.len()].clone()
    }

    async fn measure_url(&self, client: &reqwest::Client, url: &str, req_timeout: Duration) -> Option<f32> {
        let resp = client.get(url).timeout(req_timeout).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }

        let start = Instant::now();
        let download_cap = Duration::from_millis(3000).min(self.max_duration);
        let mut total_bytes: usize = 0;
        let mut stream = resp.bytes_stream();

        while let Some(chunk_res) = stream.next().await {
            match chunk_res {
                Ok(chunk) => {
                    total_bytes += chunk.len();
                    if total_bytes >= self.max_bytes || start.elapsed() >= download_cap {
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        let elapsed = start.elapsed().as_secs_f64();
        if total_bytes == 0 || elapsed <= 0.001 {
            return None;
        }
        let mbps = ((total_bytes as f64 * 8.0) / 1_000_000.0 / elapsed) as f32;
        Some((mbps * 100.0).round() / 100.0)
    }
}

#[async_trait]
impl CheckStage for SpeedTestStage {
    fn stage_name(&self) -> &'static str {
        "L3:bandwidth-speed"
    }

    async fn check(&self, node: &mut CheckedNode, ctx: &CheckContext) -> bool {
        let Some(client) = &ctx.proxy_client else {
            return self.min_speed_mbps <= 0.0;
        };

        let req_timeout = Duration::from_millis(ctx.timeout_ms).max(self.max_duration);
        let primary = self.pick_speed_url(node);
        let mut measured = self.measure_url(client, &primary, req_timeout).await;
        if measured.is_none() {
            // 主测速源失败 → 依次尝试备用源，避免单站点封禁误杀可用节点
            for fallback in self.speed_pool.iter().skip(1).take(3) {
                if fallback == &primary {
                    continue;
                }
                measured = self.measure_url(client, fallback, req_timeout).await;
                if measured.is_some() {
                    break;
                }
            }
        }
        if measured.is_none() && self.speed_url != FALLBACK_SPEED_URL {
            measured = self.measure_url(client, FALLBACK_SPEED_URL, req_timeout).await;
        }

        if let Some(mbps) = measured {
            node.result.download_mbps = Some(mbps);
            mbps >= self.min_speed_mbps
        } else {
            // 若未设最低速率门槛，保留已通过 L2 测活的节点（按评分自然排在高速节点之后）
            self.min_speed_mbps <= 0.0
        }
    }
}
