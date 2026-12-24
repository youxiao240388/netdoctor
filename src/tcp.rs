use crate::cli::TcpArgs;
use crate::stats::{RttStats, rtt_stats};
use crate::util::{family_from_flags, resolve_host, round2};
use anyhow::{Result, anyhow};
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, ContentArrangement, Table};
use serde::Serialize;
use std::time::{Duration, Instant};

#[derive(Debug, Serialize)]
pub struct TcpAttempt {
    pub seq: u32,
    pub success: bool,
    pub rtt_ms: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TcpResult {
    pub target: String,
    pub address: String,
    pub port: u16,
    pub sent: u32,
    pub connected: u32,
    pub success_percent: f64,
    #[serde(flatten)]
    pub stats: Option<RttStats>,
    pub attempts: Vec<TcpAttempt>,
}

pub async fn run(args: &TcpArgs) -> Result<u8> {
    let result = probe(
        &args.host,
        args.port,
        args.count,
        args.timeout_ms,
        args.interval_ms,
        &family_from_flags(args.ipv4, args.ipv6),
    )
    .await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        print_human(&result, args.timeout_ms);
    }
    Ok(if result.connected > 0 { 0 } else { 1 })
}

pub async fn probe(
    host: &str,
    port: u16,
    count: u32,
    timeout_ms: u64,
    interval_ms: u64,
    family: &crate::util::Family,
) -> Result<TcpResult> {
    if count == 0 {
        return Err(anyhow!("--count 必须大于 0"));
    }
    let addrs = resolve_host(host, port, family).await?;
    let addr = addrs[0];
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let mut attempts = Vec::new();

    for seq in 1..=count {
        let start = Instant::now();
        let outcome = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await;
        let attempt = match outcome {
            Ok(Ok(stream)) => {
                let rtt = start.elapsed().as_secs_f64() * 1000.0;
                drop(stream);
                TcpAttempt {
                    seq,
                    success: true,
                    rtt_ms: Some(round2(rtt)),
                    error: None,
                }
            }
            Ok(Err(err)) => TcpAttempt {
                seq,
                success: false,
                rtt_ms: None,
                error: Some(err.to_string()),
            },
            Err(_) => TcpAttempt {
                seq,
                success: false,
                rtt_ms: None,
                error: Some(format!("超时（{timeout_ms} ms）")),
            },
        };
        attempts.push(attempt);
        if seq < count {
            tokio::time::sleep(Duration::from_millis(interval_ms)).await;
        }
    }

    let connected = attempts.iter().filter(|a| a.success).count() as u32;
    let rtts: Vec<f64> = attempts.iter().filter_map(|a| a.rtt_ms).collect();
    Ok(TcpResult {
        target: host.to_string(),
        address: addr.ip().to_string(),
        port,
        sent: count,
        connected,
        success_percent: round2(connected as f64 / count as f64 * 100.0),
        stats: rtt_stats(&rtts),
        attempts,
    })
}

fn print_human(result: &TcpResult, timeout_ms: u64) {
    println!(
        "TCP 探测 {} [{}] 端口 {}：{} 次，单次超时 {} ms",
        result.target, result.address, result.port, result.sent, timeout_ms
    );
    let mut table = Table::new();
    table.load_style(UTF8_FULL);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec![
        Cell::new("#"),
        Cell::new("结果"),
        Cell::new("握手 (ms)"),
        Cell::new("备注"),
    ]);
    for a in &result.attempts {
        table.add_row(vec![
            Cell::new(a.seq),
            Cell::new(if a.success { "已连接" } else { "失败" }),
            Cell::new(
                a.rtt_ms
                    .map(|v| format!("{:.2}", v))
                    .unwrap_or_else(|| "-".to_string()),
            ),
            Cell::new(a.error.clone().unwrap_or_default()),
        ]);
    }
    println!("{table}");
    println!(
        "统计：尝试 {} · 成功 {} · 成功率 {:.1}%",
        result.sent, result.connected, result.success_percent
    );
    if let Some(st) = &result.stats {
        println!(
            "握手时延：min/avg/max = {:.2}/{:.2}/{:.2} ms · 抖动 {}",
            st.min_ms,
            st.avg_ms,
            st.max_ms,
            st.jitter_ms
                .map(|j| format!("{j:.2} ms"))
                .unwrap_or_else(|| "-".to_string())
        );
    }
    if result.connected == 0 {
        println!(
            "提示：只说明 TCP 连接未建立；请结合路由/策略/服务监听排查（本工具不判断具体原因）。"
        );
    }
}
