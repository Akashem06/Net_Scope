use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};
use netscope_core::{CapturedPacket, MockSource, PacketSource};

#[derive(Parser)]
#[command(
    name = "netscope",
    about = "Passive LAN monitor and personal traffic auditor"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Capture packets and print them live
    Capture {
        /// Use the built-in mock stream instead of a live interface
        #[arg(long)]
        mock: bool,
        /// Interface to capture on (see `netscope interfaces`)
        #[arg(long)]
        interface: Option<String>,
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

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Capture {
            mock,
            interface,
            count,
            delay_ms,
        } => run_capture(mock, interface, count, delay_ms),
        Command::Interfaces => list_interfaces(),
    }
}

/// Open the chosen source and stream packets to the terminal.
fn run_capture(
    mock: bool,
    interface: Option<String>,
    count: Option<usize>,
    delay_ms: u64,
) -> Result<()> {
    if mock {
        return capture_loop(MockSource::new(Duration::from_millis(delay_ms)), count);
    }

    #[cfg(feature = "pcap-backend")]
    {
        let interface = interface.ok_or_else(|| {
            anyhow::anyhow!("--interface is required for live capture (see `netscope interfaces`)")
        })?;
        capture_loop(netscope_core::PcapSource::open(&interface)?, count)
    }
    #[cfg(not(feature = "pcap-backend"))]
    {
        let _ = interface;
        anyhow::bail!(
            "live capture needs the pcap-backend feature, built without it. \
             Rebuild with it enabled, or run with --mock."
        )
    }
}

/// Drive any source, printing each packet until the count (if any) is reached.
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

/// Print one packet as an aligned row.
fn print_packet(pkt: &CapturedPacket) {
    let host = pkt.hostname.as_deref().unwrap_or("-");
    println!(
        "{}  {:<5}  {:<4}  {:<21} -> {:<21}  {:>6}B  {}",
        pkt.timestamp.format("%H:%M:%S%.3f"),
        pkt.direction.to_string(),
        pkt.protocol.to_string(),
        pkt.src.to_string(),
        pkt.dst.to_string(),
        pkt.length,
        host,
    );
}

/// List the interfaces the capture backend can see.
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

/// Placeholder when built without the capture backend.
#[cfg(not(feature = "pcap-backend"))]
fn list_interfaces() -> Result<()> {
    anyhow::bail!("interface listing needs the pcap-backend feature, built without it.")
}
