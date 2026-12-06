//! `alex-agentd` daemon binary entrypoint.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    alex_agentd::daemon::run().await
}
