pub mod config;
pub mod identity;
pub mod link_preview;
pub mod mcp;
pub mod model;
pub mod network;
pub mod store;

use std::sync::Arc;

use anyhow::Result;
use rmcp::ServiceExt;

pub use config::{Args, RuntimeConfig};
use mcp::LocalSendMcp;
use network::NetworkService;

pub async fn run_mcp(config: RuntimeConfig) -> Result<()> {
    let network = Arc::new(NetworkService::new(config).await?);
    network.start().await?;

    let result = LocalSendMcp::new(Arc::clone(&network))
        .serve(rmcp::transport::stdio())
        .await;
    let result: anyhow::Result<()> = match result {
        Ok(service) => service
            .waiting()
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from),
        Err(error) => Err(anyhow::Error::from(error)),
    };

    network.shutdown().await;
    result
}
