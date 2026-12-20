/************************************************************************************************
 * @file   main.rs
 *
 * @brief  netscope CLI, packet capture, device census and flow listing
 *
 * @date   2026-12-16
 * @author Aryan Kashem
 ************************************************************************************************/

//! The `netscope` binary, a thin terminal client over `netscope_core`

mod history;

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use netscope_core::{
    ArpOp, CapturedPacket, DeviceKind, DnsMessage, DnsRecord, MockSource, NameSource, NetState,
    Observation, PacketSource, RecordData,
};
#[cfg(feature = "pcap-backend")]
use netscope_core::{LocalNet, PcapSource};

use history::DbArgs;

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
        /// Packet source options
        #[command(flatten)]
        source: SourceArgs,
        /// Stop after this many packets
        #[arg(long)]
        count: Option<usize>,
    },
    /// Listen for a while, then list devices heard on the LAN
    Devices {
        /// Packet source options
        #[command(flatten)]
        source: SourceArgs,
        /// Seconds to listen on a live interface
        #[arg(long, default_value_t = 60)]
        seconds: u64,
    },
    /// Listen for a while, then list this machine's connections by traffic
    Flows {
        /// Packet source options
        #[command(flatten)]
        source: SourceArgs,
        /// Seconds to listen on a live interface
        #[arg(long, default_value_t = 30)]
        seconds: u64,
        /// Max flows to show
        #[arg(long, default_value_t = 25)]
        top: usize,
    },
    /// Record devices and traffic to the history database until Ctrl+C
    Watch {
        /// Packet source options
        #[command(flatten)]
        source: SourceArgs,
        /// Database option
        #[command(flatten)]
        db: DbArgs,
    },
    /// Show recorded devices, top hosts and events
    History {
        /// Database option
        #[command(flatten)]
        db: DbArgs,
        /// Network id (see `netscope networks`), the latest one by default
        #[arg(long)]
        network: Option<i64>,
        /// Days of traffic to add up, today included
        #[arg(long, default_value_t = 7)]
        days: u16,
        /// Max hosts to show
        #[arg(long, default_value_t = 20)]
        top: usize,
    },
    /// List networks in the history
    Networks {
        /// Database option
        #[command(flatten)]
        db: DbArgs,
    },
    /// Mark a network as yours, so its devices are saved too
    Trust {
        /// Network id (see `netscope networks`)
        id: i64,
        /// Name for the network
        #[arg(long)]
        name: Option<String>,
        /// Database option
        #[command(flatten)]
        db: DbArgs,
    },
    /// Delete a network and everything recorded on it
    Forget {
        /// Network id (see `netscope networks`)
        id: i64,
        /// Database option
        #[command(flatten)]
        db: DbArgs,
    },
    /// List capture interfaces
    Interfaces,
}

/// Options choosing where packets come from
#[derive(Args)]
#[cfg_attr(not(feature = "pcap-backend"), allow(dead_code))]
struct SourceArgs {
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
    /// Milliseconds between mock packets
    #[arg(long, default_value_t = 400)]
    delay_ms: u64,
}

impl SourceArgs {
    /// True when capturing from an interface, which never ends on its own
    fn is_live(&self) -> bool {
        self.interface.is_some()
    }

    /// Open the chosen source
    fn open(self) -> Result<Box<dyn PacketSource>> {
        if self.mock {
            let delay = Duration::from_millis(self.delay_ms);
            return Ok(Box::new(MockSource::new(delay)));
        }
        if self.interface.is_none() && self.file.is_none() {
            anyhow::bail!(
                "pick a source, --interface <name> (see `netscope interfaces`), --file or --mock"
            );
        }
        self.open_pcap()
    }

    /// Open a live interface or capture file
    #[cfg(feature = "pcap-backend")]
    fn open_pcap(self) -> Result<Box<dyn PacketSource>> {
        let source = match self.file {
            Some(path) => PcapSource::open_file(&path, LocalNet::from_ips(self.local))?,
            None => PcapSource::open(&self.interface.unwrap_or_default())?,
        };
        Ok(Box::new(source))
    }

    /// Placeholder when built without the capture backend
    #[cfg(not(feature = "pcap-backend"))]
    fn open_pcap(self) -> Result<Box<dyn PacketSource>> {
        anyhow::bail!(
            "live capture and file replay need the pcap-backend feature, built without it. \
             Rebuild with it enabled, or run with --mock."
        )
    }
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Capture { source, count } => run_capture(source.open()?, count),
        Command::Devices { source, seconds } => {
            print_devices(&observe(source, seconds)?);
            Ok(())
        }
        Command::Flows {
            source,
            seconds,
            top,
        } => {
            let file_without_local = source.file.is_some() && source.local.is_empty();
            print_flows(&observe(source, seconds)?, top);
            if file_without_local {
                println!("pass --local <this machine's address> to see flows from a file");
            }
            Ok(())
        }
        Command::Watch { source, db } => history::watch(source, db),
        Command::History {
            db,
            network,
            days,
            top,
        } => history::show(db, network, days, top),
        Command::Networks { db } => history::networks(db),
        Command::Trust { id, name, db } => history::trust(db, id, name),
        Command::Forget { id, db } => history::forget(db, id),
        Command::Interfaces => list_interfaces(),
    }
}

/// Print each packet until the source ends or the count (if any) is reached
fn run_capture(mut source: Box<dyn PacketSource>, count: Option<usize>) -> Result<()> {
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

/// Fold a source into network state, stopping a live capture after `seconds`
fn observe(args: SourceArgs, seconds: u64) -> Result<NetState> {
    let live = args.is_live();
    let mut source = args.open()?;
    if live {
        eprintln!("listening on [{}] for {seconds}s", source.name());
        source.set_deadline(Instant::now() + Duration::from_secs(seconds));
    }
    let mut state = NetState::default();
    while let Some(item) = source.next_packet() {
        state.ingest(&item?);
    }
    Ok(state)
}

/// Print the device census as a table
fn print_devices(state: &NetState) {
    let devices = state.devices();
    println!(
        "{:<39}  {:<17}  {:<8}  {:<28}  NAME",
        "ADDRESS", "MAC", "KIND", "VENDOR"
    );
    for d in &devices {
        // IPv4 sorts first, so it is the one shown when a device has both
        let ip = d.ips.iter().min().map(|ip| ip.to_string());
        let vendor = match &d.vendor {
            Some(v) => v.as_str(),
            None if d.mac.is_locally_administered() => "(private MAC)",
            None => "-",
        };
        println!(
            "{:<39}  {:<17}  {:<8}  {:<28}  {}",
            ip.as_deref().unwrap_or("-"),
            d.mac.to_string(),
            kind_label(d.kind),
            fit(vendor, 28),
            clean(d.hostname.as_deref().unwrap_or("-")),
        );
    }
    println!("{} devices", devices.len());
}

/// Print the busiest flows as a table
fn print_flows(state: &NetState, top: usize) {
    let flows = state.flows();
    println!(
        "{:>9}  {:>9}  {:>7}  {:<5}  {:<4}  {:<47}  HOST",
        "UP", "DOWN", "PACKETS", "LOCAL", "PROT", "REMOTE"
    );
    for f in flows.iter().take(top) {
        let port = f.local.port.map(|p| p.to_string());
        let source = match f.name_source {
            Some(NameSource::Sni) => " (sni)",
            Some(NameSource::Dns) => " (dns)",
            None => "",
        };
        println!(
            "{:>9}  {:>9}  {:>7}  {:<5}  {:<4}  {:<47}  {}{source}",
            human_bytes(f.bytes_up),
            human_bytes(f.bytes_down),
            f.packets,
            port.as_deref().unwrap_or("-"),
            f.protocol.to_string(),
            f.remote.to_string(),
            clean(f.hostname.as_deref().unwrap_or("-")),
        );
    }
    println!("{} of {} flows", flows.len().min(top), flows.len());
}

/// Short table label for a device category
fn kind_label(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Router => "router",
        DeviceKind::Computer => "computer",
        DeviceKind::Phone => "phone",
        DeviceKind::Printer => "printer",
        DeviceKind::MediaDevice => "media",
        DeviceKind::Iot => "iot",
        DeviceKind::Unknown => "-",
    }
}

/// Byte count with a binary unit, `1.5K`
fn human_bytes(n: u64) -> String {
    let mut value = n as f64;
    for unit in ["B", "K", "M"] {
        if value < 1024.0 {
            let decimals = usize::from(unit != "B");
            return format!("{value:.decimals$}{unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.1}G")
}

/// Cut text to at most `max` characters
fn fit(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// Replace control characters in text that came off the network
///
/// Any device on the LAN picks its own name. Printed raw, one holding terminal escape codes
/// could clear the screen or fake output.
fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Print one packet as an aligned row, followed by what was parsed from it
fn print_packet(pkt: &CapturedPacket) {
    let detail = pkt
        .observation
        .as_ref()
        .map(|obs| clean(&describe(obs)))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_defuses_terminal_escapes() {
        assert_eq!(clean("tv\x1b[2J\r\n"), "tv?[2J??");
        assert_eq!(clean("Café-TV"), "Café-TV");
    }

    #[test]
    fn human_bytes_picks_unit() {
        assert_eq!(human_bytes(999), "999B");
        assert_eq!(human_bytes(1536), "1.5K");
        assert_eq!(human_bytes(5 << 30), "5.0G");
    }
}
