//! `alex-agentd` daemon binary entrypoint.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    alex_agentd::alex_llm::install_pq_provider();
    alex_agentd::daemon::run().await
}
