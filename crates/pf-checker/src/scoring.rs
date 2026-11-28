use pf_core::{CheckResult, IpType};

/// 综合健康度评分（0.0 ~ 100.0）
/// 权重分配：延迟 35% + 带宽 35% + 解锁能力 20% + IP 质量 10%
pub fn compute_score(result: &CheckResult) -> f32 {
    // 1. 延迟分（<= 100ms 满分 35，>= 1500ms 为 0）
    let latency_score = match result.http_latency_ms.or(result.tcp_latency_ms) {
        Some(ms) if ms <= 100 => 35.0,
        Some(ms) if ms >= 1500 => 0.0,
        Some(ms) => 35.0 * (1.0 - (ms as f32 - 100.0) / 1400.0),
        None => 0.0,
    };

    // 2. 带宽分（>= 50 Mbps 满分 35）
    let speed_score = match result.download_mbps {
        Some(mbps) if mbps >= 50.0 => 35.0,
        Some(mbps) if mbps > 0.0 => 35.0 * (mbps / 50.0),
        _ => 0.0,
    };

    // 3. 流媒体/AI 解锁分（每解锁 1 项加 4 分，上限 20 分）
    let unlock_count = result.unlocks.bits().count_ones();
    let unlock_score = (unlock_count as f32 * 4.0).min(20.0);

    // 4. IP 质量分
    let ip_score = match result.ip_type {
        IpType::Residential => 10.0,
        IpType::Isp => 8.0,
        IpType::Mobile => 7.0,
        IpType::Datacenter => 3.0,
        IpType::Unknown => 2.0,
    };

    ((latency_score + speed_score + unlock_score + ip_score) * 10.0).round() / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_core::UnlockFlags;

    #[test]
    fn test_compute_score_high_quality_node() {
        let res = CheckResult {
            http_latency_ms: Some(80),
            download_mbps: Some(60.0),
            ip_type: IpType::Residential,
            unlocks: UnlockFlags::NETFLIX
                | UnlockFlags::DISNEY_PLUS
                | UnlockFlags::OPENAI
                | UnlockFlags::CLAUDE
                | UnlockFlags::GEMINI,
            ..Default::default()
        };
        assert_eq!(compute_score(&res), 100.0);
    }
}
