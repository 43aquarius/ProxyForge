use async_trait::async_trait;
use pf_core::{CheckContext, CheckStage, CheckedNode, Protocol};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// L1 阶段：纯 Rust 异步 TCP 预筛
/// 注意：Hysteria2 与 TUIC 基于 UDP/QUIC，直接放行进入 sing-box L2 检测，避免被 TCP 握手误杀
pub struct TcpPreScreenStage;

#[async_trait]
impl CheckStage for TcpPreScreenStage {
    fn stage_name(&self) -> &'static str {
        "L1:tcp-prescreen"
    }

    async fn check(&self, node: &mut CheckedNode, ctx: &CheckContext) -> bool {
        // UDP/QUIC 协议不做 TCP 预筛，直接放行给 sing-box 真实握手测活
        if matches!(
            node.node.protocol,
            Protocol::Hysteria2 { .. } | Protocol::Tuic { .. }
        ) {
            return true;
        }

        let addr = (node.node.server.as_str(), node.node.port);
        let start = Instant::now();
        let dur = Duration::from_millis(ctx.timeout_ms);

        match timeout(dur, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                node.result.tcp_latency_ms = Some(start.elapsed().as_millis() as u32);
                true
            }
            _ => false,
        }
    }
}
