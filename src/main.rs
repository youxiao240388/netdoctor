#![allow(deprecated)]

mod cli;
mod commands;
mod dns;
mod doctor;
mod gui;
mod https;
mod local;
mod model;
mod ping;
mod stats;
mod tcp;
mod util;

use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    // 不带参数启动（例如在资源管理器里双击 exe）→ 直接打开可视化操作台。
    if args.len() == 1 {
        util::setup_console_utf8();
        gui::hide_console_if_owned();
        return gui_exit();
    }
    if args.len() == 2 && args[1] == "gui" {
        util::setup_console_utf8();
        return gui_exit();
    }

    // rustls 需要进程级安装一个 CryptoProvider。这里用 ring，避免 Windows 上
    // aws-lc-rs 对 cmake/nasm 的额外构建依赖。重复安装失败可以忽略（测试里可能先装过）。
    let _ = rustls::crypto::ring::default_provider().install_default();
    util::setup_console_utf8();

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("错误：无法启动异步运行时：{err}");
            return ExitCode::from(2);
        }
    };
    runtime.block_on(async move {
        let cli = cli::Cli::parse();
        match commands::run(cli).await {
            Ok(code) => ExitCode::from(code),
            Err(err) => {
                eprintln!("错误：{err:#}");
                ExitCode::from(2)
            }
        }
    })
}

fn gui_exit() -> ExitCode {
    match gui::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("可视化操作台启动失败：{err}");
            ExitCode::from(1)
        }
    }
}
