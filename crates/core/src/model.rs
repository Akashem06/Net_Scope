//! Data types shared across net_scope: packets, endpoints, devices and flows.

use std::fmt;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A 48-bit hardware (MAC) address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MacAddr(pub [u8; 6]);

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

/// Transport or link protocol of a captured packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Arp,
    /// Not yet classified, carrying the raw IP protocol number.
    Other(u8),
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::Tcp => f.write_str("TCP"),
            Protocol::Udp => f.write_str("UDP"),
            Protocol::Icmp => f.write_str("ICMP"),
            Protocol::Arp => f.write_str("ARP"),
            Protocol::Other(n) => write!(f, "IP{n}"),
        }
    }
}

/// One end of a conversation: an IP address and, for TCP or UDP, a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: Option<u16>,
}

impl Endpoint {
    /// Build an endpoint from an address and optional port.
    pub fn new(ip: IpAddr, port: Option<u16>) -> Self {
        Self { ip, port }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(p) => write!(f, "{}:{}", self.ip, p),
            None => write!(f, "{}", self.ip),
        }
    }
}

/// Direction of a packet relative to this machine and its LAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    /// Leaving this machine for the internet or another host
    Outbound,
    /// Arriving at this machine
    Inbound,
    /// Between two other hosts on the local network
    Local,
    /// Broadcast or multicast, heard by everyone on the segment
    Broadcast,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Direction::Outbound => f.write_str("out"),
            Direction::Inbound => f.write_str("in"),
            Direction::Local => f.write_str("local"),
            Direction::Broadcast => f.write_str("bcast"),
        }
    }
}

/// A single parsed packet summary, produced by a [`crate::PacketSource`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedPacket {
    /// When the packet was captured
    pub timestamp: DateTime<Utc>,
    /// Source endpoint
    pub src: Endpoint,
    /// Destination endpoint
    pub dst: Endpoint,
    /// Transport or link protocol
    pub protocol: Protocol,
    /// Frame length in bytes
    pub length: u32,
    /// Direction relative to this machine
    pub direction: Direction,
    /// Hostname resolved from DNS or TLS SNI, when known
    pub hostname: Option<String>,
}

/// Guessed category of a device seen on the LAN, from the services it advertises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceKind {
    Router,
    Computer,
    Phone,
    Printer,
    MediaDevice,
    Iot,
    Unknown,
}

/// A device observed on the local network (the census view).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    /// Observed IP address
    pub ip: IpAddr,
    /// Hardware address, when seen (from ARP or the local segment)
    pub mac: Option<MacAddr>,
    /// Name the device announced, e.g. via mDNS or SSDP
    pub hostname: Option<String>,
    /// Vendor resolved from the MAC OUI prefix
    pub vendor: Option<String>,
    /// Guessed category
    pub kind: DeviceKind,
    /// First time net_scope saw this device
    pub first_seen: DateTime<Utc>,
    /// Most recent time net_scope saw this device
    pub last_seen: DateTime<Utc>,
}

/// An aggregated conversation between this machine and a remote endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flow {
    /// The remote end of the conversation
    pub remote: Endpoint,
    /// Hostname for the remote, when resolved
    pub hostname: Option<String>,
    /// Transport protocol
    pub protocol: Protocol,
    /// Bytes sent from this machine
    pub bytes_up: u64,
    /// Bytes received by this machine
    pub bytes_down: u64,
    /// Packet count across both directions
    pub packets: u64,
    /// First time this flow was seen
    pub first_seen: DateTime<Utc>,
    /// Most recent activity on this flow
    pub last_seen: DateTime<Utc>,
}
