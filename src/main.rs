#[tokio::main]
async fn main() -> anyhow::Result<()> {
    p2pchat::run_cli().await
}
