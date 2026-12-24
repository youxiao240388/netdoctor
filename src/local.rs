use crate::cli::IfaceArgs;
use anyhow::Result;
use serde::Serialize;

#[derive(Debug, Serialize, Clone)]
pub struct IfaceInfo {
    pub name: String,
    pub description: String,
    pub kind: String,
    pub mac: Option<String>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub prefixes: Vec<String>,
    pub gateways: Vec<String>,
    pub dns_servers: Vec<String>,
    pub ipv4_metric: u32,
}

#[derive(Debug, Serialize)]
pub struct IfaceSnapshot {
    pub adapters: Vec<IfaceInfo>,
}

#[cfg(windows)]
fn kind_label(kind: ipconfig::IfType) -> &'static str {
    use ipconfig::IfType;
    match kind {
        IfType::EthernetCsmacd => "以太网",
        IfType::Ieee80211 => "Wi-Fi",
        IfType::Ppp => "PPP",
        IfType::Tunnel => "隧道",
        IfType::SoftwareLoopback => "回环",
        IfType::Atm => "ATM",
        IfType::Iso88025Tokenring => "Token Ring",
        IfType::Ieee1394 => "IEEE 1394",
        _ => "其他",
    }
}

#[cfg(windows)]
pub fn snapshot() -> Result<IfaceSnapshot> {
    use anyhow::Context;
    use ipconfig::OperStatus;

    let adapters = ipconfig::get_adapters().context("读取 Windows 网卡信息失败")?;
    let mut out = Vec::new();
    for adapter in adapters {
        if adapter.oper_status() != OperStatus::IfOperStatusUp {
            continue;
        }
        if adapter.if_type() == ipconfig::IfType::SoftwareLoopback {
            continue;
        }
        let mac = adapter.physical_address().map(|bytes| {
            bytes
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":")
        });
        out.push(IfaceInfo {
            name: adapter.friendly_name().to_string(),
            description: adapter.description().to_string(),
            kind: kind_label(adapter.if_type()).to_string(),
            mac,
            ipv4: adapter
                .ip_addresses()
                .iter()
                .filter(|ip| ip.is_ipv4())
                .map(|ip| ip.to_string())
                .collect(),
            ipv6: adapter
                .ip_addresses()
                .iter()
                .filter(|ip| ip.is_ipv6())
                .map(|ip| ip.to_string())
                .collect(),
            prefixes: adapter
                .prefixes()
                .iter()
                .map(|(net, len)| format!("{net}/{len}"))
                .collect(),
            gateways: adapter.gateways().iter().map(|ip| ip.to_string()).collect(),
            dns_servers: adapter
                .dns_servers()
                .iter()
                .map(|ip| ip.to_string())
                .collect(),
            ipv4_metric: adapter.ipv4_metric(),
        });
    }
    Ok(IfaceSnapshot { adapters: out })
}

#[cfg(not(windows))]
pub fn snapshot() -> Result<IfaceSnapshot> {
    Err(anyhow::anyhow!("iface 在 v0.1 仅支持 Windows"))
}

pub async fn run(args: &IfaceArgs) -> Result<u8> {
    let snap = snapshot()?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&snap)?);
    } else {
        print_human(&snap);
    }
    Ok(if snap.adapters.is_empty() { 1 } else { 0 })
}

fn print_human(snap: &IfaceSnapshot) {
    if snap.adapters.is_empty() {
        println!("没有发现活动（Up）的非回环网卡。");
        return;
    }
    println!("本机活动网卡（仅列出 Up 且非回环）：");
    for (i, a) in snap.adapters.iter().enumerate() {
        println!();
        println!("[{}] {} · {}", i + 1, a.name, a.kind);
        println!("    IPv4 : {}", join_or_dash(&a.ipv4));
        println!("    IPv6 : {}", join_or_dash(&a.ipv6));
        println!("    网关 : {}", join_or_dash(&a.gateways));
        println!("    DNS  : {}", join_or_dash(&a.dns_servers));
        println!(
            "    MAC  : {}",
            a.mac.clone().unwrap_or_else(|| "-".to_string())
        );
        if !a.prefixes.is_empty() {
            println!("    前缀 : {}", a.prefixes.join(", "));
        }
    }
}

fn join_or_dash(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items.join(", ")
    }
}
