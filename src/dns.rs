use crate::cli::{DnsArgs, DnsType};
use crate::util::round2;
use anyhow::{Context, Result, anyhow};
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, ContentArrangement, Table};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RecordType;
use serde::Serialize;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Serialize)]
pub struct DnsResult {
    pub query: String,
    pub record_type: String,
    /// 实际使用的 DNS 服务器（IP 列表）
    pub servers: Vec<String>,
    pub elapsed_ms: f64,
    pub success: bool,
    pub answers: Vec<String>,
    pub error: Option<String>,
}

impl DnsResult {
    fn failed(
        query: &str,
        rtype: DnsType,
        servers: Vec<String>,
        elapsed_ms: f64,
        error: String,
    ) -> Self {
        DnsResult {
            query: query.to_string(),
            record_type: rtype.label().to_string(),
            servers,
            elapsed_ms: round2(elapsed_ms),
            success: false,
            answers: Vec::new(),
            error: Some(error),
        }
    }
}

pub fn record_type(rtype: DnsType) -> RecordType {
    match rtype {
        DnsType::A => RecordType::A,
        DnsType::Aaaa => RecordType::AAAA,
        DnsType::Cname => RecordType::CNAME,
        DnsType::Mx => RecordType::MX,
        DnsType::Txt => RecordType::TXT,
        DnsType::Ns => RecordType::NS,
        DnsType::Soa => RecordType::SOA,
        DnsType::Ptr => RecordType::PTR,
    }
}

/// PTR 查询如果给的是 IP，就按 RFC 1035 / RFC 3596 转成反向域名。
fn query_name(name: &str, rtype: DnsType) -> String {
    if !matches!(rtype, DnsType::Ptr) {
        return name.to_string();
    }
    match name.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        Ok(IpAddr::V6(v6)) => {
            let mut out = String::new();
            for byte in v6.octets().iter().rev() {
                out.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
            }
            out.push_str("ip6.arpa");
            out
        }
        Err(_) => name.to_string(),
    }
}

/// 用系统 DNS 配置构造 Resolver；如果指定了 server，则只查询该服务器。
fn build_resolver(server: Option<&str>, timeout_ms: u64) -> Result<(TokioResolver, Vec<String>)> {
    let config = match server {
        Some(server) => {
            let ip: IpAddr = server
                .parse()
                .with_context(|| format!("--server 需要是 IP 地址，收到：{server}"))?;
            ResolverConfig::from_parts(None, Vec::new(), vec![NameServerConfig::udp_and_tcp(ip)])
        }
        None => {
            hickory_resolver::system_conf::read_system_conf()
                .map_err(|e| anyhow!("读取系统 DNS 配置失败：{e}"))?
                .0
        }
    };

    let servers: Vec<String> = config
        .name_servers()
        .iter()
        .map(|ns| ns.ip.to_string())
        .collect();
    let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    let opts = builder.options_mut();
    opts.timeout = Duration::from_millis(timeout_ms.max(1));
    opts.attempts = 1;
    let resolver = builder
        .build()
        .map_err(|e| anyhow!("初始化 DNS 解析器失败：{e}"))?;
    Ok((resolver, servers))
}

pub async fn lookup(
    name: &str,
    rtype: DnsType,
    server: Option<&str>,
    timeout_ms: u64,
) -> Result<DnsResult> {
    let (resolver, servers) = build_resolver(server, timeout_ms)?;
    let lookup_name = query_name(name, rtype);
    let started = Instant::now();
    let outer = Duration::from_millis(timeout_ms.max(1)) + Duration::from_millis(250);
    let outcome = tokio::time::timeout(
        outer,
        resolver.lookup(lookup_name.as_str(), record_type(rtype)),
    )
    .await;
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;

    match outcome {
        Ok(Ok(lookup)) => {
            let answers: Vec<String> = lookup
                .answers()
                .iter()
                .map(|record| record.data.to_string())
                .collect();
            Ok(DnsResult {
                query: name.to_string(),
                record_type: rtype.label().to_string(),
                servers,
                elapsed_ms: round2(elapsed),
                success: true,
                answers,
                error: None,
            })
        }
        Ok(Err(err)) => Ok(DnsResult::failed(
            name,
            rtype,
            servers,
            elapsed,
            err.to_string(),
        )),
        Err(_) => Ok(DnsResult::failed(
            name,
            rtype,
            servers,
            elapsed,
            format!("DNS 查询超时（{timeout_ms} ms）"),
        )),
    }
}

pub async fn run(args: &DnsArgs) -> Result<u8> {
    let result = lookup(
        &args.name,
        args.rtype,
        args.server.as_deref(),
        args.timeout_ms,
    )
    .await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        print_human(&result);
    }
    Ok(if result.success { 0 } else { 1 })
}

pub fn print_human(result: &DnsResult) {
    println!(
        "DNS 查询 {}（{}） · 服务器：{} · 耗时 {:.1} ms",
        result.query,
        result.record_type,
        if result.servers.is_empty() {
            "（无）".to_string()
        } else {
            result.servers.join(", ")
        },
        result.elapsed_ms
    );
    if result.success {
        if result.answers.is_empty() {
            println!("解析成功，但没有返回 {} 记录。", result.record_type);
        } else {
            let mut table = Table::new();
            table.load_style(UTF8_FULL);
            table.set_content_arrangement(ContentArrangement::Dynamic);
            table.set_header(vec![Cell::new("#"), Cell::new("记录值")]);
            for (i, answer) in result.answers.iter().enumerate() {
                table.add_row(vec![Cell::new(i + 1), Cell::new(answer)]);
            }
            println!("{table}");
        }
    } else {
        println!(
            "解析失败：{}",
            result
                .error
                .clone()
                .unwrap_or_else(|| "未知错误".to_string())
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptr_ipv4_expands_to_in_addr_arpa() {
        assert_eq!(query_name("8.8.4.4", DnsType::Ptr), "4.4.8.8.in-addr.arpa");
    }

    #[test]
    fn ptr_ipv6_expands_to_ip6_arpa() {
        let name = query_name("2001:4860:4860::8888", DnsType::Ptr);
        assert!(name.ends_with("ip6.arpa"));
        assert!(name.starts_with("8.8.8.8.0.0.0.0.0.0.0.0."));
    }

    #[test]
    fn non_ptr_keeps_name() {
        assert_eq!(query_name("example.com", DnsType::A), "example.com");
    }
}
