use crate::cli::{Cli, Command};
use anyhow::Result;

pub async fn run(cli: Cli) -> Result<u8> {
    match cli.command {
        Command::Doctor(args) => crate::doctor::run(&args).await,
        Command::Ping(args) => crate::ping::run(&args).await,
        Command::Tcp(args) => crate::tcp::run(&args).await,
        Command::Dns(args) => crate::dns::run(&args).await,
        Command::Https(args) => crate::https::run(&args).await,
        Command::Iface(args) => crate::local::run(&args).await,
        Command::Version => {
            println!("netdoctor {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
    }
}
