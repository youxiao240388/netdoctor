use anyhow::{Context, Result, anyhow};
use std::net::SocketAddr;

pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub enum Family {
    Any,
    V4,
    V6,
}

pub fn family_from_flags(ipv4: bool, ipv6: bool) -> Family {
    if ipv4 {
        Family::V4
    } else if ipv6 {
        Family::V6
    } else {
        Family::Any
    }
}

/// 解析主机名为地址列表，按 family 过滤。返回的第一个地址可作为探测地址。
pub async fn resolve_host(host: &str, port: u16, family: &Family) -> Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("无法解析主机名 {host}"))?
        .collect();
    let filtered: Vec<SocketAddr> = match family {
        Family::Any => addrs,
        Family::V4 => addrs.into_iter().filter(|a| a.is_ipv4()).collect(),
        Family::V6 => addrs.into_iter().filter(|a| a.is_ipv6()).collect(),
    };
    if filtered.is_empty() {
        return Err(anyhow!("主机 {host} 没有符合要求的地址"));
    }
    Ok(filtered)
}

/// 在 Windows 控制台里把输出代码页切到 UTF-8，避免 PowerShell 5.1 下中文乱码。
/// 输出被重定向时不影响结果。
#[cfg(windows)]
pub fn setup_console_utf8() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleOutputCP(w_code_page_id: u32) -> i32;
    }
    unsafe {
        SetConsoleOutputCP(65001);
    }
}

#[cfg(not(windows))]
pub fn setup_console_utf8() {}
