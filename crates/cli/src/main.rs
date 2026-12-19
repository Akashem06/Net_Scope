/************************************************************************************************
 * @file   main.rs
 *
 * @brief  netscope CLI, live capture, file replay and interface listing
 *
 * @date   2026-12-16
 * @author Aryan Kashem
 ************************************************************************************************/

//! The `netscope` binary, a thin terminal client over `netscope_core`

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};
use netscope_core::{
    ArpOp, CapturedPacket, DnsMessage, DnsRecord, MockSource, Observation, PacketSource, RecordData,
};

/// Max DNS records shown on one line
const MAX_RECORDS_SHOWN: usize = 4;

/// Command line arguments
#[derive(Parser)]
#[command(
    name = "netscope",
    about = "Passive LAN monitor and personal traffic auditor"
)]
struct Cli {
    /// Subcommand to run
    #[command(subcommand)]
    command: Command,
}

/// netscope subcommands
#[derive(Subcommand)]
enum Command {
    /// Capture packets and print them live
    Capture {
        /// Use the built-in mock stream instead of a live interface
        #[arg(long, conflicts_with_all = ["interface", "file"])]
        mock: bool,
        /// Interface to capture on (see `netscope interfaces`)
        #[arg(long, conflicts_with = "file")]
        interface: Option<String>,
        /// Replay a .pcap / .pcapng file instead of capturing live
        #[arg(long)]
        file: Option<PathBuf>,
        /// This machine's address in the replayed file, for in / out direction (repeatable)
        #[arg(long = "local", requires = "file")]
        local: Vec<IpAddr>,
        /// Stop after this many packets
        #[arg(long)]
        count: Option<usize>,
        /// Milliseconds between mock packets
        #[arg(long, default_value_t = 400)]
        delay_ms: u64,
    },
    /// List capture interfaces
    Interfaces,
}

/// Where packets come from
#[cfg_attr(not(feature = "pcap-backend"), allow(dead_code))]
enum SourceKind {
    /// Built-in canned stream
    Mock(Duration),
    /// Live interface by name
    Live(String),
    /// Capture file plus this machine's addresses in it
    File(PathBuf, Vec<IpAddr>),
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Capture {
            mock,
            interface,
            file,
            local,
            count,
            delay_ms,
        } => {
            let kind = match (mock, interface, file) {
                (true, _, _) => SourceKind::Mock(Duration::from_millis(delay_ms)),
                (_, _, Some(path)) => SourceKind::File(path, local),
                (_, Some(name), None) => SourceKind::Live(name),
                (false, None, None) => anyhow::bail!(
                    "pick a source, --interface <name> (see `netscope interfaces`), --file or --mock"
                ),
            };
            run_capture(kind, count)
        }
        Command::Interfaces => list_interfaces(),
    }
}

/// Open the chosen source and stream packets to the terminal
fn run_capture(kind: SourceKind, count: Option<usize>) -> Result<()> {
    match kind {
        SourceKind::Mock(delay) => capture_loop(MockSource::new(delay), count),
        #[cfg(feature = "pcap-backend")]
        SourceKind::Live(name) => capture_loop(netscope_core::PcapSource::open(&name)?, count),
        #[cfg(feature = "pcap-backend")]
        SourceKind::File(path, local) => {
            let local = netscope_core::LocalNet::from_ips(local);
            capture_loop(netscope_core::PcapSource::open_file(&path, local)?, count)
        }
        #[cfg(not(feature = "pcap-backend"))]
        SourceKind::Live(_) | SourceKind::File(..) => anyhow::bail!(
            "live capture and file replay need the pcap-backend feature, built without it. \
             Rebuild with it enabled, or run with --mock."
        ),
    }
}

/// Drive any source, printing each packet until the count (if any) is reached
fn capture_loop<S: PacketSource>(mut source: S, count: Option<usize>) -> Result<()> {
    println!("netscope capture on [{}]", source.name());
    let mut n = 0usize;
    while let Some(item) = source.next_packet() {
        print_packet(&item?);
        n += 1;
        if count.is_some_and(|limit| n >= limit) {
            break;
        }
    }
    println!("captured {n} packets");
    Ok(())
}

/// Print one packet as an aligned row, followed by what was parsed from it
fn print_packet(pkt: &CapturedPacket) {
    let detail = pkt
        .observation
        .as_ref()
        .map(describe)
        .unwrap_or_else(|| "-".to_string());
    println!(
        "{}  {:<5}  {:<4}  {:<21} -> {:<21}  {:>6}B  {}",
        pkt.timestamp.format("%H:%M:%S%.3f"),
        pkt.direction.to_string(),
        pkt.protocol.to_string(),
        pkt.src.to_string(),
        pkt.dst.to_string(),
        pkt.length,
        detail,
    );
}

/// One-line summary of an observation
fn describe(obs: &Observation) -> String {
    match obs {
        Observation::Arp(a) => match a.op {
            ArpOp::Request => format!(
                "ARP  who-has {} tell {} [{}]",
                a.target_ip, a.sender_ip, a.sender_mac
            ),
            ArpOp::Reply => format!("ARP  {} is-at {}", a.sender_ip, a.sender_mac),
            ArpOp::Other(op) => format!("ARP  op {op} from {} [{}]", a.sender_ip, a.sender_mac),
        },
        Observation::Dns(m) => format!("DNS  {}", describe_dns(m)),
        Observation::Mdns(m) => format!("mDNS {}", describe_dns(m)),
        Observation::Dhcp(d) => {
            let kind = d
                .msg_type
                .map(|t| format!("{t:?}").to_uppercase())
                .unwrap_or_else(|| "BOOTP".into());
            let mut out = format!("DHCP {kind}");
            if let Some(mac) = d.client_mac {
                out.push_str(&format!(" [{mac}]"));
            }
            for field in [&d.hostname, &d.vendor_class].into_iter().flatten() {
                out.push_str(&format!(" {field}"));
            }
            if let Some(ip) = d.requested_ip {
                out.push_str(&format!(" wants {ip}"));
            }
            out
        }
        Observation::Ssdp(s) => {
            let parts: Vec<&str> = [&s.server, &s.target]
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect();
            format!("SSDP {} {}", s.method, parts.join(" | "))
        }
        Observation::TlsSni(name) => format!("SNI  {name}"),
    }
}

/// Questions, then answers as `name -> value` pairs, capped to keep one line
fn describe_dns(m: &DnsMessage) -> String {
    if !m.is_response {
        return format!("? {}", m.questions.join(", "));
    }
    if m.records.is_empty() {
        return format!("{} -> no answer", m.questions.join(", "));
    }
    let mut shown: Vec<String> = m
        .records
        .iter()
        .take(MAX_RECORDS_SHOWN)
        .map(describe_record)
        .collect();
    if m.records.len() > MAX_RECORDS_SHOWN {
        shown.push(format!("+{} more", m.records.len() - MAX_RECORDS_SHOWN));
    }
    shown.join(", ")
}

/// Short form of one DNS record
fn describe_record(r: &DnsRecord) -> String {
    let value = match &r.data {
        RecordData::A(ip) => ip.to_string(),
        RecordData::Aaaa(ip) => ip.to_string(),
        RecordData::Cname(n) => format!("CNAME {n}"),
        RecordData::Ptr(n) => format!("PTR {n}"),
        RecordData::Srv { target, port } => format!("SRV {target}:{port}"),
        RecordData::Txt(t) => format!("TXT {}", t.join(" ")),
        RecordData::Other(t) => format!("type {t}"),
    };
    format!("{} -> {value}", r.name)
}

/// List the interfaces the capture backend can see
#[cfg(feature = "pcap-backend")]
fn list_interfaces() -> Result<()> {
    let interfaces = netscope_core::list_interfaces()?;
    if interfaces.is_empty() {
        println!("no capture interfaces found");
        return Ok(());
    }
    for iface in interfaces {
        let desc = iface.description.as_deref().unwrap_or("-");
        let addrs: Vec<String> = iface.addresses.iter().map(|a| a.to_string()).collect();
        println!("{}\n    {}\n    [{}]\n", iface.name, desc, addrs.join(", "));
    }
    Ok(())
}

/// Placeholder when built without the capture backend
#[cfg(not(feature = "pcap-backend"))]
fn list_interfaces() -> Result<()> {
    anyhow::bail!("interface listing needs the pcap-backend feature, built without it.")
}
