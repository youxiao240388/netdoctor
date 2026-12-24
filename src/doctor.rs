use crate::cli::{DnsType, DoctorArgs};
use crate::model::{Status, Step};
use crate::util::{round2, setup_console_utf8};
use crate::{dns, https, local, ping, tcp};
use anyhow::{Context, Result};
use chrono::{DateTime, Local, SecondsFormat};
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, ContentArrangement, Table};
use serde::Serialize;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub tool: String,
    pub version: String,
    pub started_at: String,
    pub finished_at: String,
    pub hostname: String,
    pub os: String,
    pub target: String,
    pub port: u16,
    pub count: u32,
    pub timeout_ms: u64,
    pub status: Status,
    pub conclusion: String,
    pub steps: Vec<Step>,
    pub report_file: Option<String>,
}

fn step(
    id: &str,
    title: &str,
    status: Status,
    summary: String,
    elapsed_ms: f64,
    detail: Value,
) -> Step {
    Step {
        id: id.to_string(),
        title: title.to_string(),
        status,
        summary,
        elapsed_ms: round2(elapsed_ms),
        detail,
    }
}

fn ms_since(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn skipped(id: &str, title: &str, reason: &str) -> Step {
    step(
        id,
        title,
        Status::Skip,
        reason.to_string(),
        0.0,
        json!({"skipped": true}),
    )
}

fn unique(items: impl Iterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

pub async fn run(args: &DoctorArgs) -> Result<u8> {
    setup_console_utf8();
    let mut report = diagnose(args).await?;
    if let Some(path) = &args.report {
        write_report(path, &report, args.port, args.count, args.timeout_ms)?;
        report.report_file = Some(path.to_string_lossy().to_string());
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_human(&report);
    }
    Ok(if report.status == Status::Fail { 1 } else { 0 })
}

/// 运行分层体检并返回结构化报告（不打印、不写文件）。CLI 和 GUI 共用。
pub async fn diagnose(args: &DoctorArgs) -> Result<DoctorReport> {
    let started_at: DateTime<Local> = Local::now();
    let target = args.target.trim().to_string();
    let count = args.count.max(1);
    let timeout_ms = args.timeout_ms.max(1);
    let mut steps: Vec<Step> = Vec::new();

    // ---------- 1. 本机网络快照 ----------
    let t = Instant::now();
    match local::snapshot() {
        Ok(snap) => {
            let gateways = unique(
                snap.adapters
                    .iter()
                    .flat_map(|a| a.gateways.iter().cloned()),
            );
            let dns_servers = unique(
                snap.adapters
                    .iter()
                    .flat_map(|a| a.dns_servers.iter().cloned()),
            );
            let (status, summary) = if snap.adapters.is_empty() {
                (Status::Warn, "没有发现活动的非回环网卡".to_string())
            } else if gateways.is_empty() {
                (
                    Status::Warn,
                    format!(
                        "活动网卡 {} 张，但未发现默认网关（可能为纯内网/手动配置）",
                        snap.adapters.len()
                    ),
                )
            } else {
                (
                    Status::Pass,
                    format!(
                        "活动网卡 {} 张；网关 {}；DNS {}",
                        snap.adapters.len(),
                        gateways.join(", "),
                        if dns_servers.is_empty() {
                            "（无）".to_string()
                        } else {
                            dns_servers.join(", ")
                        }
                    ),
                )
            };
            steps.push(step(
                "local",
                "本机网络",
                status,
                summary,
                ms_since(t),
                serde_json::to_value(&snap).unwrap_or(Value::Null),
            ));
        }
        Err(err) => {
            steps.push(step(
                "local",
                "本机网络",
                Status::Warn,
                format!("读取本机网卡失败：{err:#}"),
                ms_since(t),
                json!({"error": format!("{err:#}")}),
            ));
        }
    }

    // ---------- 2. DNS 解析 ----------
    let mut resolved_ip: Option<IpAddr> = target.parse::<IpAddr>().ok();
    let t = Instant::now();
    if let Some(ip) = resolved_ip {
        steps.push(step(
            "dns",
            "DNS 解析",
            Status::Skip,
            format!("目标是 IP 地址 {ip}，跳过 DNS 解析"),
            ms_since(t),
            json!({"skipped": true}),
        ));
    } else {
        let mut attempts: Vec<Value> = Vec::new();
        let mut descriptions: Vec<String> = Vec::new();
        for rtype in [DnsType::A, DnsType::Aaaa] {
            match dns::lookup(&target, rtype, None, timeout_ms).await {
                Ok(res) => {
                    let ips: Vec<IpAddr> = res
                        .answers
                        .iter()
                        .filter_map(|answer| answer.parse::<IpAddr>().ok())
                        .collect();
                    if ips.is_empty() {
                        descriptions.push(format!(
                            "{}：{}",
                            rtype.label(),
                            res.error
                                .clone()
                                .unwrap_or_else(|| "成功但无记录".to_string())
                        ));
                    } else {
                        descriptions.push(format!(
                            "{} 解析到 {}（{:.1} ms）",
                            rtype.label(),
                            ips.iter()
                                .map(|ip| ip.to_string())
                                .collect::<Vec<_>>()
                                .join(", "),
                            res.elapsed_ms
                        ));
                        if resolved_ip.is_none() {
                            resolved_ip = Some(ips[0]);
                        }
                    }
                    attempts.push(serde_json::to_value(&res).unwrap_or(Value::Null));
                }
                Err(err) => {
                    descriptions.push(format!("{}：{err:#}", rtype.label()));
                    attempts.push(json!({
                        "record_type": rtype.label(),
                        "success": false,
                        "error": format!("{err:#}")
                    }));
                }
            }
            if resolved_ip.is_some() {
                break;
            }
        }
        let (status, summary) = if resolved_ip.is_some() {
            (Status::Pass, descriptions.join("；"))
        } else {
            (Status::Fail, descriptions.join("；"))
        };
        steps.push(step(
            "dns",
            "DNS 解析",
            status,
            summary,
            ms_since(t),
            json!({"attempts": attempts}),
        ));
    }

    let ip = match resolved_ip {
        Some(ip) => ip,
        None => {
            steps.push(skipped("ping", "ICMP 探测", "DNS 解析失败，跳过 ICMP 探测"));
            steps.push(skipped("tcp", "TCP 端口", "DNS 解析失败，跳过 TCP 探测"));
            steps.push(skipped(
                "https",
                "HTTPS 探测",
                "DNS 解析失败，跳过 HTTPS 探测",
            ));
            return Ok(finish(
                &target, args.port, count, timeout_ms, started_at, steps,
            ));
        }
    };

    // ---------- 3. ICMP 探测（信息性：不参与最终可用性判定）----------
    let t = Instant::now();
    match ping::probe(&target, ip, count, timeout_ms, 200).await {
        Ok(res) => {
            let (status, summary) = if res.received == 0 {
                (
                    Status::Warn,
                    format!(
                        "ICMP 无响应（{} 次全部超时）。可能被目标或中间设备限禁，不代表业务不可用",
                        res.sent
                    ),
                )
            } else if res.received < res.sent {
                (
                    Status::Warn,
                    format!(
                        "收到 {}/{}，丢包 {:.1}%，avg {} ms",
                        res.received,
                        res.sent,
                        res.loss_percent,
                        res.stats
                            .as_ref()
                            .map(|s| format!("{:.2}", s.avg_ms))
                            .unwrap_or_else(|| "-".into())
                    ),
                )
            } else {
                (
                    Status::Pass,
                    format!(
                        "收到 {}/{}，avg {} ms",
                        res.received,
                        res.sent,
                        res.stats
                            .as_ref()
                            .map(|s| format!("{:.2}", s.avg_ms))
                            .unwrap_or_else(|| "-".into())
                    ),
                )
            };
            steps.push(step(
                "ping",
                "ICMP 探测",
                status,
                summary,
                ms_since(t),
                serde_json::to_value(&res).unwrap_or(Value::Null),
            ));
        }
        Err(err) => {
            steps.push(step(
                "ping",
                "ICMP 探测",
                Status::Warn,
                format!("ICMP 探测不可用：{err:#}"),
                ms_since(t),
                json!({"error": format!("{err:#}")}),
            ));
        }
    }

    // ---------- 4. TCP 端口 ----------
    let t = Instant::now();
    let tcp_result = tcp::probe(
        &ip.to_string(),
        args.port,
        count,
        timeout_ms,
        200,
        &crate::util::Family::Any,
    )
    .await;
    let tcp_failed;
    match tcp_result {
        Ok(res) => {
            let (status, summary) = if res.connected == 0 {
                tcp_failed = true;
                (
                    Status::Fail,
                    format!(
                        "TCP {} 连接失败（{}/{} 次）{}",
                        args.port,
                        res.connected,
                        res.sent,
                        first_error(&res.attempts.iter().find_map(|a| a.error.clone()))
                    ),
                )
            } else if res.connected < res.sent {
                tcp_failed = false;
                (
                    Status::Warn,
                    format!(
                        "{}/{} 次连接成功，成功率 {:.1}%",
                        res.connected, res.sent, res.success_percent
                    ),
                )
            } else {
                tcp_failed = false;
                (
                    Status::Pass,
                    format!(
                        "TCP {} 可达，握手 avg {} ms",
                        args.port,
                        res.stats
                            .as_ref()
                            .map(|s| format!("{:.2}", s.avg_ms))
                            .unwrap_or_else(|| "-".into())
                    ),
                )
            };
            steps.push(step(
                "tcp",
                "TCP 端口",
                status,
                summary,
                ms_since(t),
                serde_json::to_value(&res).unwrap_or(Value::Null),
            ));
        }
        Err(err) => {
            tcp_failed = true;
            steps.push(step(
                "tcp",
                "TCP 端口",
                Status::Fail,
                format!("TCP 探测失败：{err:#}"),
                ms_since(t),
                json!({"error": format!("{err:#}")}),
            ));
        }
    }

    if tcp_failed {
        steps.push(skipped(
            "https",
            "HTTPS 探测",
            "TCP 端口不可达，跳过 HTTPS 探测",
        ));
        return Ok(finish(
            &target, args.port, count, timeout_ms, started_at, steps,
        ));
    }

    // ---------- 5. HTTPS 探测 ----------
    let t = Instant::now();
    let url = https_url(&target, args.port);
    match https::probe(&url, timeout_ms).await {
        Ok(res) => {
            let cert_days = res.cert.as_ref().map(|c| c.days_remaining);
            let (status, summary) = if let Some(err) = &res.error {
                (Status::Fail, format!("HTTPS 请求失败：{err}"))
            } else if res.status.unwrap_or(0) >= 500 {
                (
                    Status::Fail,
                    format!(
                        "HTTPS 可达但服务端返回 {}（{} ms）",
                        res.status.unwrap_or(0),
                        res.total_ms
                    ),
                )
            } else if let Some(days) = cert_days {
                if days < 0 {
                    (Status::Fail, format!("证书已过期（已过期 {} 天）", -days))
                } else if days <= 30 {
                    (
                        Status::Warn,
                        format!(
                            "HTTPS {}，但证书将在 {} 天内过期（剩余 {} 天）",
                            res.status.unwrap_or(0),
                            days + 1,
                            days
                        ),
                    )
                } else if res.status.unwrap_or(0) >= 400 {
                    (
                        Status::Warn,
                        format!(
                            "HTTPS 可达但返回 {}（网络/TLS 通，检查路径或鉴权）",
                            res.status.unwrap_or(0)
                        ),
                    )
                } else {
                    (
                        Status::Pass,
                        format!(
                            "HTTPS {} · 证书剩余 {} 天 · 总耗时 {} ms",
                            res.status.unwrap_or(0),
                            days,
                            res.total_ms
                        ),
                    )
                }
            } else if res.status.unwrap_or(0) >= 400 {
                (
                    Status::Warn,
                    format!("HTTPS 可达但返回 {}", res.status.unwrap_or(0)),
                )
            } else {
                (
                    Status::Pass,
                    format!("HTTPS {}（{} ms）", res.status.unwrap_or(0), res.total_ms),
                )
            };
            steps.push(step(
                "https",
                "HTTPS 探测",
                status,
                summary,
                ms_since(t),
                serde_json::to_value(&res).unwrap_or(Value::Null),
            ));
        }
        Err(err) => {
            steps.push(step(
                "https",
                "HTTPS 探测",
                Status::Fail,
                format!("HTTPS 探测失败：{err:#}"),
                ms_since(t),
                json!({"error": format!("{err:#}")}),
            ));
        }
    }

    Ok(finish(
        &target, args.port, count, timeout_ms, started_at, steps,
    ))
}

fn first_error(error: &Option<String>) -> String {
    match error {
        Some(e) => format!("；最后错误：{e}"),
        None => String::new(),
    }
}

fn https_url(target: &str, port: u16) -> String {
    let host = if target.contains(':') && !target.starts_with('[') {
        format!("[{target}]")
    } else {
        target.to_string()
    };
    if port == 443 {
        format!("https://{host}/")
    } else {
        format!("https://{host}:{port}/")
    }
}

fn overall_status(steps: &[Step]) -> Status {
    if steps.iter().any(|s| s.status == Status::Fail) {
        Status::Fail
    } else if steps.iter().any(|s| s.status == Status::Warn) {
        Status::Warn
    } else {
        Status::Pass
    }
}

fn conclusion(steps: &[Step], target: &str, port: u16) -> String {
    let find = |id: &str| steps.iter().find(|s| s.id == id);
    if find("dns").is_some_and(|s| s.status == Status::Fail) {
        return format!(
            "DNS 解析失败：无法解析 {target}（A/AAAA 均无结果或查询失败），详见 DNS 步骤。"
        );
    }
    if let Some(tcp_step) = find("tcp").filter(|s| s.status == Status::Fail) {
        return format!(
            "业务不可达：DNS 正常，但 TCP {port} 不可达。{}请查路由、防火墙策略或服务监听。",
            tcp_step.summary
        );
    }
    if let Some(https_step) = find("https").filter(|s| s.status == Status::Fail) {
        return format!("HTTPS 异常：TCP {port} 可连接，但 {}。", https_step.summary);
    }
    let warns: Vec<String> = steps
        .iter()
        .filter(|s| s.status == Status::Warn)
        .map(|s| format!("{}：{}", s.title, s.summary))
        .collect();
    if warns.is_empty() {
        format!("正常：{target} 的 DNS、TCP {port} 与 HTTPS 检查均通过。")
    } else {
        format!("基本正常，有 {} 项提醒：{}", warns.len(), warns.join("；"))
    }
}

fn finish(
    target: &str,
    port: u16,
    count: u32,
    timeout_ms: u64,
    started_at: DateTime<Local>,
    steps: Vec<Step>,
) -> DoctorReport {
    let status = overall_status(&steps);
    let text = conclusion(&steps, target, port);
    DoctorReport {
        tool: "netdoctor".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        started_at: started_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        finished_at: Local::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        hostname: std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "unknown".to_string()),
        os: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        target: target.to_string(),
        port,
        count,
        timeout_ms,
        status,
        conclusion: text,
        steps,
        report_file: None,
    }
}

fn print_human(report: &DoctorReport) {
    println!(
        "netdoctor 网络体检 · 目标 {}:{} · {}",
        report.target, report.port, report.started_at
    );
    println!("本机：{} · 工具版本 {}", report.hostname, report.version);
    println!();
    println!("结论：{}", report.conclusion);
    println!();
    let mut table = Table::new();
    table.load_style(UTF8_FULL);
    table.set_width(120);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec![
        Cell::new("检查项"),
        Cell::new("状态"),
        Cell::new("耗时(ms)"),
        Cell::new("说明"),
    ]);
    for s in &report.steps {
        table.add_row(vec![
            Cell::new(&s.title),
            Cell::new(s.status.label()),
            Cell::new(format!("{:.1}", s.elapsed_ms)),
            Cell::new(&s.summary),
        ]);
    }
    println!("{table}");
    if let Some(path) = &report.report_file {
        println!("Markdown 报告已写入：{path}");
    }
    if report.status == Status::Warn {
        println!("提示：退出码 0 表示主链路可用；注意项见上表。");
    }
}

pub fn write_report(
    path: &Path,
    report: &DoctorReport,
    port: u16,
    count: u32,
    timeout_ms: u64,
) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建目录失败：{}", parent.display()))?;
    }
    let mut md = String::new();
    md.push_str("# netdoctor 网络体检报告\n\n");
    md.push_str(&format!("- 生成时间：{}\n", report.started_at));
    md.push_str(&format!("- 工具版本：netdoctor {}\n", report.version));
    md.push_str(&format!("- 本机：{} · {}\n", report.hostname, report.os));
    md.push_str(&format!("- 目标：{}:{}\n", report.target, report.port));
    md.push_str(&format!(
        "- 复现命令：`netdoctor doctor {} --port {} --count {} --timeout-ms {}`\n",
        report.target, port, count, timeout_ms
    ));
    md.push_str(&format!(
        "\n## 结论\n\n**{}** — {}\n\n",
        report.status.label(),
        report.conclusion
    ));
    md.push_str("## 检查明细\n\n");
    md.push_str("| 检查项 | 状态 | 耗时(ms) | 说明 |\n| --- | --- | ---: | --- |\n");
    for s in &report.steps {
        md.push_str(&format!(
            "| {} | {} | {:.1} | {} |\n",
            escape_md(&s.title),
            s.status.label(),
            s.elapsed_ms,
            escape_md(&s.summary)
        ));
    }
    md.push_str("\n## 各步骤详情\n\n");
    for (i, s) in report.steps.iter().enumerate() {
        md.push_str(&format!(
            "### {}. {} — {}\n\n",
            i + 1,
            s.title,
            s.status.label()
        ));
        md.push_str(&format!("{}\n\n", s.summary));
        md.push_str("```json\n");
        md.push_str(
            &serde_json::to_string_pretty(&s.detail).unwrap_or_else(|_| "null".to_string()),
        );
        md.push_str("\n```\n\n");
    }
    md.push_str("---\n\n");
    md.push_str(
        "*由 netdoctor 生成。本报告只记录用户指定的目标与当时的观测结果，不构成对第三方网络的扫描或修改。*\n",
    );
    std::fs::write(path, md).with_context(|| format!("写入报告失败：{}", path.display()))?;
    Ok(())
}

fn escape_md(text: &str) -> String {
    text.replace('|', "\\|").replace(['\n', '\r'], " ")
}
