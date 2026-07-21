use anyhow::Result;
use clap::{CommandFactory, Parser};
use localsend_cli::{Args, run_mcp};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(tracing::Level::INFO)
        .with_target(false)
        .init();

    let args = Args::parse();
    if !args.mcp {
        Args::command().print_help()?;
        println!();
        return Ok(());
    }

    run_mcp(args.resolve()?).await
}
