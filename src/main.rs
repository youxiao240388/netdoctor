#![allow(deprecated)]

mod cli;
mod commands;
mod dns;
mod doctor;
mod https;
mod local;
mod model;
mod ping;
mod stats;
mod tcp;
mod util;

use clap::Parser;
use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // rustls 需要进程级安装一个 CryptoProvider。这里用 ring，避免 Windows 上
    // aws-lc-rs 对 cmake/nasm 的额外构建依赖。重复安装失败可以忽略（测试里可能先装过）。
    let _ = rustls::crypto::ring::default_provider().install_default();
    util::setup_console_utf8();

    let cli = cli::Cli::parse();
    match commands::run(cli).await {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("错误：{err:#}");
            ExitCode::from(2)
        }
    }
}
