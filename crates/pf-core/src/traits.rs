use crate::config::OutputProfile;
use crate::error::CoreResult;
use crate::model::{CheckedNode, NodeIR, RawPayload, UnlockFlags};
use async_trait::async_trait;
use tokio::sync::mpsc;

#[async_trait]
pub trait Collector: Send + Sync {
    fn name(&self) -> &str;
    async fn fetch(&self, tx: mpsc::Sender<RawPayload>) -> CoreResult<usize>;
}

pub trait Parser: Send + Sync {
    fn parse(&self, payload: &RawPayload) -> Vec<NodeIR>;
}

pub struct CheckContext {
    pub timeout_ms: u64,
    pub proxy_client: Option<reqwest::Client>,
}

#[async_trait]
pub trait CheckStage: Send + Sync {
    fn stage_name(&self) -> &'static str;
    async fn check(&self, node: &mut CheckedNode, ctx: &CheckContext) -> bool;
}

#[async_trait]
pub trait UnlockProbe: Send + Sync {
    fn flag(&self) -> UnlockFlags;
    async fn probe(&self, client: &reqwest::Client) -> bool;
}

pub trait Converter: Send + Sync {
    fn format_id(&self) -> &'static str;
    fn convert(&self, nodes: &[CheckedNode], profile: &OutputProfile) -> CoreResult<String>;
}

#[async_trait]
pub trait Publisher: Send + Sync {
    fn target_name(&self) -> &str;
    async fn publish(&self, filename: &str, content: &str) -> CoreResult<()>;
}
