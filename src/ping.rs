use crate::cli::PingArgs;
use crate::stats::{RttStats, rtt_stats};
use crate::util::{family_from_flags, resolve_host, round2};
use anyhow::{Result, anyhow};
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, ContentArrangement, Table};
use serde::Serialize;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Serialize)]
pub struct PingSample {
    pub seq: u32,
    pub success: bool,
    pub rtt_ms: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PingResult {
    pub target: String,
    pub address: String,
    pub sent: u32,
    pub received: u32,
    pub loss_percent: f64,
    #[serde(flatten)]
    pub stats: Option<RttStats>,
    pub samples: Vec<PingSample>,
}

pub async fn run(args: &PingArgs) -> Result<u8> {
    let family = family_from_flags(args.ipv4, args.ipv6);
    let addrs = resolve_host(&args.host, 0, &family).await?;
    let ip = addrs[0].ip();
    let result = probe(
        &args.host,
        ip,
        args.count,
        args.timeout_ms,
        args.interval_ms,
    )
    .await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        print_human(&result, args.timeout_ms);
    }
    Ok(if result.received > 0 { 0 } else { 1 })
}

pub async fn probe(
    target: &str,
    ip: IpAddr,
    count: u32,
    timeout_ms: u64,
    interval_ms: u64,
) -> Result<PingResult> {
    if count == 0 {
        return Err(anyhow!("--count 必须大于 0"));
    }
    let mut samples = Vec::new();
    let timeout_ms = timeout_ms.clamp(1, u32::MAX as u64) as u32;

    #[cfg(windows)]
    let pinger = {
        let mut p =
            winping::Pinger::new().map_err(|e| anyhow!("无法创建 Windows ICMP 句柄：{e}"))?;
        p.set_timeout(timeout_ms);
        p
    };
    #[cfg(windows)]
    let mut buffer = winping::Buffer::new();
    #[cfg(not(windows))]
    let _ = timeout_ms;

    for seq in 1..=count {
        #[cfg(windows)]
        let sample = match pinger.send(ip, &mut buffer) {
            Ok(rtt) => PingSample {
                seq,
                success: true,
                rtt_ms: Some(rtt as f64),
                error: None,
            },
            Err(err) => PingSample {
                seq,
                success: false,
                rtt_ms: None,
                error: Some(err.to_string()),
            },
        };
        #[cfg(not(windows))]
        let sample = {
            let _ = ip;
            PingSample {
                seq,
                success: false,
                rtt_ms: None,
                error: Some("v0.1 的 ICMP 探测仅支持 Windows".to_string()),
            }
        };
        samples.push(sample);
        if seq < count {
            tokio::time::sleep(Duration::from_millis(interval_ms)).await;
        }
    }

    let received = samples.iter().filter(|s| s.success).count() as u32;
    let rtts: Vec<f64> = samples.iter().filter_map(|s| s.rtt_ms).collect();
    let loss_percent = round2((count - received) as f64 / count as f64 * 100.0);
    Ok(PingResult {
        target: target.to_string(),
        address: ip.to_string(),
        sent: count,
        received,
        loss_percent,
        stats: rtt_stats(&rtts),
        samples,
    })
}

fn print_human(result: &PingResult, timeout_ms: u64) {
    println!(
        "ICMP Ping {} [{}]：发送 {} 次，超时 {} ms",
        result.target, result.address, result.sent, timeout_ms
    );
    let mut table = Table::new();
    table.load_style(UTF8_FULL);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec![
        Cell::new("#"),
        Cell::new("结果"),
        Cell::new("RTT (ms)"),
        Cell::new("备注"),
    ]);
    for s in &result.samples {
        table.add_row(vec![
            Cell::new(s.seq),
            Cell::new(if s.success { "回复" } else { "失败" }),
            Cell::new(
                s.rtt_ms
                    .map(|v| format!("{:.2}", v))
                    .unwrap_or_else(|| "-".to_string()),
            ),
            Cell::new(s.error.clone().unwrap_or_default()),
        ]);
    }
    println!("{table}");
    println!(
        "统计：已发送 {} · 已接收 {} · 丢包率 {:.1}%",
        result.sent, result.received, result.loss_percent
    );
    if let Some(st) = &result.stats {
        println!(
            "时延：min/avg/max = {:.2}/{:.2}/{:.2} ms · 抖动 {}",
            st.min_ms,
            st.avg_ms,
            st.max_ms,
            st.jitter_ms
                .map(|j| format!("{j:.2} ms"))
                .unwrap_or_else(|| "-".to_string())
        );
    }
    if result.received == 0 {
        println!("提示：100% 丢包。ICMP 可能被目标或中间设备限禁，建议再用 tcp 探测端口确认。");
    }
}
