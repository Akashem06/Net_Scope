/************************************************************************************************
 * @file   model.rs
 *
 * @brief  Data types shared across net_scope
 *
 * @date   2026-12-16
 * @author Aryan Kashem
 ************************************************************************************************/

//! Packets, endpoints, devices, flows and the protocol observations parsed from them

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A 48-bit hardware (MAC) address
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// The Ethernet broadcast address, ff:ff:ff:ff:ff:ff
    pub const BROADCAST: MacAddr = MacAddr([0xff; 6]);

    /// True for broadcast and multicast addresses (I/G bit set in the first octet)
    pub fn is_group(&self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// True for self-assigned MACs (U/L bit set in the first octet)
    ///
    /// Phones pick a random one per network to resist tracking, and VMs use them too. They
    /// carry no vendor information.
    pub fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }
}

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

/// Transport or link protocol of a captured packet
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    /// Transmission Control Protocol (IP protocol 6)
    Tcp,
    /// User Datagram Protocol (IP protocol 17)
    Udp,
    /// ICMP or ICMPv6 (IP protocol 1 or 58)
    Icmp,
    /// Address Resolution Protocol (ethertype 0x0806, no IP layer)
    Arp,
    /// Any other IP protocol, carrying its raw IP protocol number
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

/// One end of a conversation, an IP address plus a port for TCP or UDP
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Endpoint {
    /// IP address
    pub ip: IpAddr,
    /// TCP or UDP port, `None` for portless protocols
    pub port: Option<u16>,
}

impl Endpoint {
    /// Build an endpoint from an address and optional port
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

/// Direction of a packet relative to this machine and its LAN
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

/// A single parsed packet summary, produced by a [`crate::PacketSource`]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedPacket {
    /// When the packet was captured
    pub timestamp: DateTime<Utc>,
    /// Source endpoint (ARP sender address for ARP)
    pub src: Endpoint,
    /// Destination endpoint (ARP target address for ARP)
    pub dst: Endpoint,
    /// Transport or link protocol
    pub protocol: Protocol,
    /// Frame length in bytes, as seen on the wire
    pub length: u32,
    /// Direction relative to this machine
    pub direction: Direction,
    /// Source hardware address from the Ethernet header
    pub src_mac: Option<MacAddr>,
    /// Protocol-level facts parsed from the payload, when the packet carried any
    pub observation: Option<Observation>,
}

/// A protocol-level fact parsed from a packet payload
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Observation {
    /// ARP request or reply, binding an IPv4 address to a MAC
    Arp(ArpInfo),
    /// Unicast DNS message (UDP 53)
    Dns(DnsMessage),
    /// Multicast DNS message (UDP 5353), a device announcing names and services
    Mdns(DnsMessage),
    /// DHCP message (UDP 67/68), a device joining or renewing its lease
    Dhcp(DhcpInfo),
    /// SSDP / UPnP announcement or search (UDP 1900)
    Ssdp(SsdpInfo),
    /// Server name from a TLS ClientHello
    TlsSni(String),
}

/// ARP operation code
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArpOp {
    /// "Who has this IP?" (opcode 1), sent to broadcast
    Request,
    /// "This IP is at this MAC" (opcode 2)
    Reply,
    /// Any other opcode (RARP, InARP), carrying the raw value
    Other(u16),
}

/// Fields of an Ethernet / IPv4 ARP packet
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpInfo {
    /// Request, reply or other
    pub op: ArpOp,
    /// MAC of the host sending the ARP
    pub sender_mac: MacAddr,
    /// IPv4 address of the host sending the ARP
    pub sender_ip: Ipv4Addr,
    /// MAC being asked about, zero in a request
    pub target_mac: MacAddr,
    /// IPv4 address being asked about
    pub target_ip: Ipv4Addr,
}

/// A parsed DNS or mDNS message, reduced to the parts net_scope uses
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsMessage {
    /// True for a response (QR bit set)
    pub is_response: bool,
    /// Names asked about in the question section
    pub questions: Vec<String>,
    /// Records from the answer and additional sections
    pub records: Vec<DnsRecord>,
}

/// One DNS resource record
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsRecord {
    /// Owner name of the record
    pub name: String,
    /// Time to live in seconds
    pub ttl: u32,
    /// Decoded record data
    pub data: RecordData,
}

/// Decoded data of the record types net_scope understands
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RecordData {
    /// IPv4 address (type 1)
    A(Ipv4Addr),
    /// IPv6 address (type 28)
    Aaaa(Ipv6Addr),
    /// Canonical name alias (type 5)
    Cname(String),
    /// Pointer, used by mDNS to list service instances (type 12)
    Ptr(String),
    /// Service location (type 33)
    Srv {
        /// Host providing the service
        target: String,
        /// Port the service listens on
        port: u16,
    },
    /// Text strings, mDNS service metadata like model names (type 16)
    Txt(Vec<String>),
    /// Any other type, carrying the raw type number
    Other(u16),
}

/// DHCP message type, from option 53
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DhcpMsgType {
    /// Client looking for a server (1)
    Discover,
    /// Server offering an address (2)
    Offer,
    /// Client requesting an address (3)
    Request,
    /// Client declining an offered address (4)
    Decline,
    /// Server confirming a lease (5)
    Ack,
    /// Server refusing a request (6)
    Nak,
    /// Client giving up its lease (7)
    Release,
    /// Client asking for config only (8)
    Inform,
    /// Any other type, carrying the raw value
    Other(u8),
}

/// Identity fields from a DHCP message
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DhcpInfo {
    /// Message type (option 53), when present
    pub msg_type: Option<DhcpMsgType>,
    /// Client hardware address (chaddr)
    pub client_mac: Option<MacAddr>,
    /// Hostname the client announced (option 12)
    pub hostname: Option<String>,
    /// Vendor class identifier (option 60), hints at the OS
    pub vendor_class: Option<String>,
    /// Address the client asked for (option 50)
    pub requested_ip: Option<Ipv4Addr>,
}

/// Headers from an SSDP message
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SsdpInfo {
    /// Start line verb, `NOTIFY`, `M-SEARCH` or `HTTP` for a search response
    pub method: String,
    /// SERVER header, usually OS, UPnP version and product
    pub server: Option<String>,
    /// NT (notify) or ST (search) header, the device or service type
    pub target: Option<String>,
    /// USN header, unique service name
    pub usn: Option<String>,
    /// LOCATION header. Recorded only, never fetched (fetching it would be an active probe)
    pub location: Option<String>,
}

/// Guessed category of a device seen on the LAN, from the services it advertises
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceKind {
    /// Gateway or access point
    Router,
    /// Laptop or desktop
    Computer,
    /// Phone or tablet
    Phone,
    /// Printer or scanner
    Printer,
    /// TV, speaker or streaming stick
    MediaDevice,
    /// Other smart-home device
    Iot,
    /// Not enough signal to guess
    Unknown,
}

/// A device observed on the local network (the census view)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    /// Hardware address, the identity of the device on this network
    pub mac: MacAddr,
    /// IPv4 and IPv6 addresses seen in use, may be empty before a lease is granted
    pub ips: Vec<IpAddr>,
    /// Name the device announced over DHCP or mDNS
    pub hostname: Option<String>,
    /// Vendor resolved from the MAC prefix, `None` for random MACs
    pub vendor: Option<String>,
    /// DHCP vendor class, hints at the OS
    pub vendor_class: Option<String>,
    /// mDNS and SSDP service types the device offers
    pub services: Vec<String>,
    /// Guessed category
    pub kind: DeviceKind,
    /// First time net_scope saw this device
    pub first_seen: DateTime<Utc>,
    /// Most recent time net_scope saw this device
    pub last_seen: DateTime<Utc>,
}

/// Where a flow's hostname came from
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NameSource {
    /// TLS ClientHello of this exact connection
    Sni,
    /// Earlier DNS answer for the remote address, may name another site on a shared address
    Dns,
}

/// An aggregated conversation between this machine and a remote endpoint
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flow {
    /// This machine's end of the conversation
    pub local: Endpoint,
    /// The remote end of the conversation
    pub remote: Endpoint,
    /// Hostname for the remote, when known
    pub hostname: Option<String>,
    /// How the hostname was learned
    pub name_source: Option<NameSource>,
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
    /// Most recent time this flow was active
    pub last_seen: DateTime<Utc>,
}
