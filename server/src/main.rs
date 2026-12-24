#![forbid(unsafe_code)]
use anyhow::Result;
use tokio::signal::unix::{signal, SignalKind};
use tokio_util::sync::CancellationToken;
use xray_rust_server::{cli, compat, config, runtime::Server};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xray-rust-server: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    compat::maybe_exec()?;
    let Some(options) = cli::arguments(std::env::args().skip(1))? else {
        return Ok(());
    };
    let raw = cli::read(&options.source).await?;
    let (raw, plan) = compat::split_source(raw, options.loopback, &options.source)?;
    let profile = config::parse_source(&raw, &options.dirs, options.loopback, &options.source)?;
    drop(raw);
    let server = Server::prepare(profile, options.loopback)?;
    if options.check {
        if let Some(plan) = &plan {
            plan.check().await?;
        }
        println!("Configuration OK.");
        return Ok(());
    }
    let mut term = signal(SignalKind::terminate())?;
    let token = CancellationToken::new();
    let shutdown = token.clone();
    tokio::spawn(async move {
        tokio::select! {_=tokio::signal::ctrl_c()=>{},_=term.recv()=>{}}
        shutdown.cancel();
    });
    server.run_mixed(token, plan).await
}
