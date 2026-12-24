use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "netdoctor",
    version,
    about = "面向网络工程师和运维的排障工具箱（Windows 优先）",
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// 一键分层体检：DNS → ICMP → TCP → HTTPS，给出中文结论
    Doctor(DoctorArgs),
    /// ICMP 连续探测：延迟、丢包、抖动
    Ping(PingArgs),
    /// TCP 端口连通性与握手时延
    Tcp(TcpArgs),
    /// DNS 查询：记录类型、指定服务器、耗时
    Dns(DnsArgs),
    /// HTTPS 探测：状态码、耗时、TLS 证书信息
    Https(HttpsArgs),
    /// 本机网络快照：网卡、地址、网关、DNS
    Iface(IfaceArgs),
    /// 打开可视化操作台（不带参数启动时默认进入）
    Gui,
    /// 显示版本信息
    Version,
}

#[derive(clap::Args, Debug)]
pub struct DoctorArgs {
    /// 目标主机名或 IP（如 example.com）
    pub target: String,
    /// 用于 TCP / HTTPS 探测的端口
    #[arg(long, default_value_t = 443)]
    pub port: u16,
    /// ICMP 探测次数
    #[arg(short = 'n', long, default_value_t = 3)]
    pub count: u32,
    /// 单次探测超时（毫秒）
    #[arg(long, default_value_t = 2000)]
    pub timeout_ms: u64,
    /// 额外生成 Markdown 报告
    #[arg(long, value_name = "FILE")]
    pub report: Option<PathBuf>,
    /// 输出 JSON（不打印人类可读文本）
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args, Debug)]
pub struct PingArgs {
    /// 目标主机名或 IP
    pub host: String,
    /// 探测次数
    #[arg(short = 'c', long = "count", default_value_t = 4)]
    pub count: u32,
    /// 单次超时（毫秒）
    #[arg(long = "timeout-ms", default_value_t = 1000)]
    pub timeout_ms: u64,
    /// 两次探测之间的间隔（毫秒）
    #[arg(long = "interval-ms", default_value_t = 300)]
    pub interval_ms: u64,
    /// 仅使用 IPv4
    #[arg(short = '4', long = "ipv4", conflicts_with = "ipv6")]
    pub ipv4: bool,
    /// 仅使用 IPv6
    #[arg(short = '6', long = "ipv6")]
    pub ipv6: bool,
    /// 输出 JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args, Debug)]
pub struct TcpArgs {
    /// 目标主机名或 IP
    pub host: String,
    /// 目标端口
    pub port: u16,
    /// 探测次数
    #[arg(short = 'c', long = "count", default_value_t = 4)]
    pub count: u32,
    /// 单次超时（毫秒）
    #[arg(long = "timeout-ms", default_value_t = 2000)]
    pub timeout_ms: u64,
    /// 两次探测之间的间隔（毫秒）
    #[arg(long = "interval-ms", default_value_t = 300)]
    pub interval_ms: u64,
    /// 仅使用 IPv4
    #[arg(short = '4', long = "ipv4", conflicts_with = "ipv6")]
    pub ipv4: bool,
    /// 仅使用 IPv6
    #[arg(short = '6', long = "ipv6")]
    pub ipv6: bool,
    /// 输出 JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum DnsType {
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Ns,
    Soa,
    Ptr,
}

impl DnsType {
    pub fn label(self) -> &'static str {
        match self {
            DnsType::A => "A",
            DnsType::Aaaa => "AAAA",
            DnsType::Cname => "CNAME",
            DnsType::Mx => "MX",
            DnsType::Txt => "TXT",
            DnsType::Ns => "NS",
            DnsType::Soa => "SOA",
            DnsType::Ptr => "PTR",
        }
    }
}

#[derive(clap::Args, Debug)]
pub struct DnsArgs {
    /// 要查询的域名（或其反向 IP，用于 PTR）
    pub name: String,
    /// 记录类型
    #[arg(
        short = 't',
        long = "type",
        value_enum,
        ignore_case = true,
        default_value = "a"
    )]
    pub rtype: DnsType,
    /// 指定 DNS 服务器 IP（默认使用系统 DNS 配置）
    #[arg(long, value_name = "IP")]
    pub server: Option<String>,
    /// 超时（毫秒）
    #[arg(long, default_value_t = 5000)]
    pub timeout_ms: u64,
    /// 输出 JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args, Debug)]
pub struct HttpsArgs {
    /// URL 或主机名（如 https://example.com/ 或 example.com）
    pub target: String,
    /// 超时（毫秒）
    #[arg(long, default_value_t = 10000)]
    pub timeout_ms: u64,
    /// 输出 JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args, Debug)]
pub struct IfaceArgs {
    /// 输出 JSON
    #[arg(long)]
    pub json: bool,
}
