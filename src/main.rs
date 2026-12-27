use clap::Parser;
use color_eyre::eyre::Result;
use sthp::Cli;
use tracing_subscriber::EnvFilter;

fn main() -> Result<()> {
    let args = Cli::parse();
    // Fork before starting any Tokio workers. Keep relative stats paths stable.
    #[cfg(unix)]
    if args.detached {
        daemonize::Daemonize::new()
            .working_directory(std::env::current_dir()?)
            .start()?;
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("sthp=warn"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
    color_eyre::install()?;

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(sthp::run(args))
}
