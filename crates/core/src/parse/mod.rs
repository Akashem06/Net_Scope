/************************************************************************************************
 * @file   mod.rs
 *
 * @brief  Frame parser, raw Ethernet bytes to a CapturedPacket
 *
 * @date   2026-12-17
 * @author Aryan Kashem
 ************************************************************************************************/

//! The parse layer. etherparse slices Ethernet, ARP, IP and TCP / UDP, then the payload goes
//! to one hand-rolled protocol parser picked by port (DNS, mDNS, DHCP, SSDP) or by content
//! (TLS ClientHello). Pure apart from the TLS reassembly buffer, so it runs without Npcap.

mod dhcp;
mod dns;
mod link;
mod reader;
mod ssdp;
mod tls;

use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, Utc};
use etherparse::{IpNumber, LinkSlice, NetSlice, SlicedPacket, TransportSlice};

use crate::model::{CapturedPacket, Direction, Endpoint, MacAddr, Observation, Protocol};

pub use reader::Reader;
pub use tls::TlsReassembler;

/// UDP port for DNS
const PORT_DNS: u16 = 53;
/// UDP port for DHCP servers
const PORT_DHCP_SERVER: u16 = 67;
/// UDP port for DHCP clients
const PORT_DHCP_CLIENT: u16 = 68;
/// UDP port for SSDP
const PORT_SSDP: u16 = 1900;
/// UDP port for mDNS
const PORT_MDNS: u16 = 5353;

/// An address bound to this machine, with its netmask when known
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalAddr {
    /// Interface address
    pub ip: IpAddr,
    /// Subnet mask, used to spot directed broadcasts like 192.168.1.255
    pub netmask: Option<IpAddr>,
}

/// This machine's addresses, used to classify packet direction
#[derive(Debug, Clone, Default)]
pub struct LocalNet {
    /// Addresses bound to the capture interface
    addrs: Vec<LocalAddr>,
}

impl LocalNet {
    /// Build from interface addresses and their netmasks
    pub fn new(addrs: Vec<LocalAddr>) -> Self {
        Self { addrs }
    }

    /// Build from bare addresses, for file replay where netmasks are unknown
    pub fn from_ips(ips: impl IntoIterator<Item = IpAddr>) -> Self {
        Self::new(
            ips.into_iter()
                .map(|ip| LocalAddr { ip, netmask: None })
                .collect(),
        )
    }

    /// True if no addresses are known
    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty()
    }

    /// True if `ip` belongs to this machine
    pub fn is_local(&self, ip: IpAddr) -> bool {
        self.addrs.iter().any(|a| a.ip == ip)
    }

    /// True for multicast, the limited broadcast, or a directed broadcast of one of our subnets
    pub fn is_broadcast(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                v4.is_multicast()
                    || v4.is_broadcast()
                    || self.addrs.iter().any(|a| directed_broadcast(a) == Some(v4))
            }
            IpAddr::V6(v6) => v6.is_multicast(),
        }
    }

    /// Classify a packet from `src` to `dst`, sent to Ethernet address `dst_mac`
    pub fn direction(&self, src: IpAddr, dst: IpAddr, dst_mac: Option<MacAddr>) -> Direction {
        if dst_mac.is_some_and(|m| m.is_group()) || self.is_broadcast(dst) {
            return Direction::Broadcast;
        }
        match (self.is_local(src), self.is_local(dst)) {
            (true, false) => Direction::Outbound,
            (false, true) => Direction::Inbound,
            _ => Direction::Local,
        }
    }
}

/// Directed broadcast of an IPv4 subnet, address | !mask. `None` for /32 or unknown masks
fn directed_broadcast(a: &LocalAddr) -> Option<Ipv4Addr> {
    match (a.ip, a.netmask?) {
        (IpAddr::V4(ip), IpAddr::V4(mask)) if mask != Ipv4Addr::BROADCAST => {
            Some(Ipv4Addr::from(u32::from(ip) | !u32::from(mask)))
        }
        _ => None,
    }
}

/// Turns raw Ethernet frames into packet summaries with protocol observations
#[derive(Default)]
pub struct Parser {
    /// This machine's addresses
    local: LocalNet,
    /// Buffers ClientHellos split across segments
    tls: TlsReassembler,
}

impl Parser {
    /// Build a parser that classifies direction against `local`
    pub fn new(local: LocalNet) -> Self {
        Self {
            local,
            tls: TlsReassembler::default(),
        }
    }

    /// Replace this machine's addresses, after joining another network or a new lease
    pub fn set_local(&mut self, local: LocalNet) {
        self.local = local;
    }

    /// Parse one Ethernet frame, `None` if it is malformed or neither IP nor ARP
    ///
    /// `len` is the length on the wire, which can exceed `data.len()` when the capture
    /// snaplen cut the frame short.
    pub fn parse_frame(
        &mut self,
        ts: DateTime<Utc>,
        len: u32,
        data: &[u8],
    ) -> Option<CapturedPacket> {
        let sliced = SlicedPacket::from_ethernet(data).ok()?;
        let (src_mac, dst_mac) = match &sliced.link {
            Some(LinkSlice::Ethernet2(eth)) => (
                Some(MacAddr(eth.source())),
                Some(MacAddr(eth.destination())),
            ),
            _ => (None, None),
        };

        let (src_ip, dst_ip, ip_number) = match sliced.net? {
            NetSlice::Arp(arp) => {
                return self.arp_packet(ts, len, src_mac, dst_mac, &link::arp(&arp)?);
            }
            NetSlice::Ipv4(ip) => {
                let h = ip.header();
                let (s, d) = (h.source_addr(), h.destination_addr());
                (IpAddr::V4(s), IpAddr::V4(d), ip.payload().ip_number)
            }
            NetSlice::Ipv6(ip) => {
                let h = ip.header();
                let (s, d) = (h.source_addr(), h.destination_addr());
                (IpAddr::V6(s), IpAddr::V6(d), ip.payload().ip_number)
            }
        };

        let (sport, dport) = match &sliced.transport {
            Some(TransportSlice::Tcp(t)) => (Some(t.source_port()), Some(t.destination_port())),
            Some(TransportSlice::Udp(u)) => (Some(u.source_port()), Some(u.destination_port())),
            _ => (None, None),
        };
        let src = Endpoint::new(src_ip, sport);
        let dst = Endpoint::new(dst_ip, dport);

        let observation = match &sliced.transport {
            Some(TransportSlice::Tcp(t)) => self
                .tls
                .push(ts, (src, dst), t.sequence_number(), t.payload())
                .map(Observation::TlsSni),
            Some(TransportSlice::Udp(u)) => {
                udp_observation(u.source_port(), u.destination_port(), u.payload())
            }
            _ => None,
        };

        Some(CapturedPacket {
            timestamp: ts,
            src,
            dst,
            protocol: protocol(ip_number),
            length: len,
            direction: self.local.direction(src_ip, dst_ip, dst_mac),
            src_mac,
            observation,
        })
    }

    /// Build the summary for an ARP frame, sender to target
    fn arp_packet(
        &self,
        ts: DateTime<Utc>,
        len: u32,
        src_mac: Option<MacAddr>,
        dst_mac: Option<MacAddr>,
        arp: &crate::model::ArpInfo,
    ) -> Option<CapturedPacket> {
        let (s, d) = (IpAddr::V4(arp.sender_ip), IpAddr::V4(arp.target_ip));
        Some(CapturedPacket {
            timestamp: ts,
            src: Endpoint::new(s, None),
            dst: Endpoint::new(d, None),
            protocol: Protocol::Arp,
            length: len,
            direction: self.local.direction(s, d, dst_mac),
            src_mac,
            observation: Some(Observation::Arp(*arp)),
        })
    }
}

/// Map an IP protocol number to a [`Protocol`]
fn protocol(n: IpNumber) -> Protocol {
    match n {
        IpNumber::TCP => Protocol::Tcp,
        IpNumber::UDP => Protocol::Udp,
        IpNumber::ICMP | IpNumber::IPV6_ICMP => Protocol::Icmp,
        other => Protocol::Other(other.0),
    }
}

/// Pick a parser for a UDP payload by well-known port, on either end
fn udp_observation(sport: u16, dport: u16, payload: &[u8]) -> Option<Observation> {
    let on = |port: u16| sport == port || dport == port;
    if on(PORT_MDNS) {
        dns::parse(payload).map(Observation::Mdns)
    } else if on(PORT_DNS) {
        dns::parse(payload).map(Observation::Dns)
    } else if on(PORT_DHCP_SERVER) || on(PORT_DHCP_CLIENT) {
        dhcp::parse(payload).map(Observation::Dhcp)
    } else if on(PORT_SSDP) {
        ssdp::parse(payload).map(Observation::Ssdp)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use etherparse::{ArpEthIpv4Packet, ArpOperation, PacketBuilder};
    use proptest::prelude::*;

    use super::*;
    use crate::model::{ArpOp, DhcpMsgType, RecordData};

    /// This machine's MAC in the fixtures
    const ME_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x52];
    /// Router MAC in the fixtures
    const ROUTER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
    /// This machine's IPv4 address in the fixtures
    const ME: [u8; 4] = [192, 168, 1, 52];
    /// Router IPv4 address in the fixtures
    const ROUTER: [u8; 4] = [192, 168, 1, 1];

    /// A parser for 192.168.1.52/24
    fn parser() -> Parser {
        Parser::new(LocalNet::new(vec![LocalAddr {
            ip: IpAddr::V4(ME.into()),
            netmask: Some(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0))),
        }]))
    }

    /// Wrap a UDP payload in Ethernet and IPv4 headers
    fn udp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ethernet2(ME_MAC, ROUTER_MAC)
            .ipv4(src, dst, 64)
            .udp(sport, dport)
            .write(&mut out, payload)
            .unwrap();
        out
    }

    /// Wrap a TCP payload in Ethernet and IPv4 headers, from this machine
    fn tcp_frame(dst: [u8; 4], seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ethernet2(ME_MAC, ROUTER_MAC)
            .ipv4(ME, dst, 64)
            .tcp(51022, 443, seq, 64240)
            .write(&mut out, payload)
            .unwrap();
        out
    }

    /// Parse a frame with the current time and its own length
    fn run(p: &mut Parser, frame: &[u8]) -> Option<CapturedPacket> {
        p.parse_frame(Utc::now(), frame.len() as u32, frame)
    }

    #[test]
    fn arp_request_is_broadcast_with_observation() {
        let mut frame = Vec::new();
        let arp = ArpEthIpv4Packet {
            operation: ArpOperation::REQUEST,
            sender_mac: ME_MAC,
            sender_ipv4: ME,
            target_mac: [0; 6],
            target_ipv4: ROUTER,
        };
        PacketBuilder::ethernet2(ME_MAC, [0xff; 6])
            .arp(arp.into())
            .write(&mut frame)
            .unwrap();

        let pkt = run(&mut parser(), &frame).unwrap();
        assert_eq!(pkt.protocol, Protocol::Arp);
        assert_eq!(pkt.direction, Direction::Broadcast);
        assert_eq!(pkt.src_mac, Some(MacAddr(ME_MAC)));
        let Some(Observation::Arp(info)) = pkt.observation else {
            panic!("expected ARP observation");
        };
        assert_eq!(info.op, ArpOp::Request);
        assert_eq!(info.target_ip, Ipv4Addr::from(ROUTER));
    }

    #[test]
    fn dns_response_is_inbound_with_records() {
        let frame = udp_frame(ROUTER, ME, 53, 54213, &dns::tests::instagram_response());
        let pkt = run(&mut parser(), &frame).unwrap();
        assert_eq!(pkt.direction, Direction::Inbound);
        assert_eq!(pkt.protocol, Protocol::Udp);
        let Some(Observation::Dns(msg)) = pkt.observation else {
            panic!("expected DNS observation");
        };
        assert!(msg
            .records
            .iter()
            .any(|r| r.data == RecordData::A(Ipv4Addr::new(157, 240, 22, 35))));
    }

    #[test]
    fn dhcp_and_ssdp_are_dispatched_by_port() {
        let frame = udp_frame([0; 4], [255; 4], 68, 67, &dhcp::tests::android_request());
        let pkt = run(&mut parser(), &frame).unwrap();
        assert_eq!(pkt.direction, Direction::Broadcast);
        assert!(matches!(
            pkt.observation,
            Some(Observation::Dhcp(ref d)) if d.msg_type == Some(DhcpMsgType::Request)
        ));

        let frame = udp_frame(
            ROUTER,
            [239, 255, 255, 250],
            1900,
            1900,
            ssdp::tests::ROUTER_NOTIFY,
        );
        let pkt = run(&mut parser(), &frame).unwrap();
        assert!(matches!(pkt.observation, Some(Observation::Ssdp(_))));
    }

    #[test]
    fn directed_broadcast_is_classified() {
        let frame = udp_frame(ME, [192, 168, 1, 255], 5000, 5000, b"x");
        let mut p = parser();
        assert_eq!(run(&mut p, &frame).unwrap().direction, Direction::Broadcast);
        assert!(!p
            .local
            .is_broadcast(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 255))));
    }

    #[test]
    fn split_client_hello_yields_sni_on_second_segment() {
        let rec = tls::tests::client_hello("www.google.com", 1700);
        let (a, b) = rec.split_at(1460);
        let mut p = parser();
        let first = run(&mut p, &tcp_frame([142, 250, 0, 1], 7, a)).unwrap();
        assert_eq!(first.direction, Direction::Outbound);
        assert_eq!(first.observation, None);
        let second = run(&mut p, &tcp_frame([142, 250, 0, 1], 7 + a.len() as u32, b)).unwrap();
        assert_eq!(
            second.observation,
            Some(Observation::TlsSni("www.google.com".into()))
        );
    }

    #[test]
    fn other_ip_protocols_keep_their_number() {
        let mut frame = Vec::new();
        PacketBuilder::ethernet2(ME_MAC, ROUTER_MAC)
            .ipv4(ME, ROUTER, 64)
            .write(&mut frame, IpNumber(253), &[1, 2, 3, 4])
            .unwrap();
        // 253 is reserved for experiments (RFC 3692), so etherparse never slices it
        assert_eq!(
            run(&mut parser(), &frame).unwrap().protocol,
            Protocol::Other(253)
        );
    }

    proptest! {
        // Hostile input never panics or hangs, whatever the bytes
        #[test]
        fn parsers_survive_random_bytes(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = dns::parse(&data);
            let _ = dhcp::parse(&data);
            let _ = ssdp::parse(&data);
            let _ = tls::server_name(&data);
            let _ = run(&mut parser(), &data);
        }

        // Valid messages with random bytes overwritten, so parsing gets deep before it breaks
        #[test]
        fn parsers_survive_corrupted_messages(
            edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..16),
            cut in any::<usize>(),
        ) {
            let fixtures = [
                dns::tests::instagram_response(),
                dhcp::tests::android_request(),
                tls::tests::client_hello("example.com", 64),
            ];
            for mut msg in fixtures {
                for &(i, b) in &edits {
                    let n = msg.len();
                    msg[i % n] = b;
                }
                msg.truncate(cut % (msg.len() + 1));
                let _ = dns::parse(&msg);
                let _ = dhcp::parse(&msg);
                let _ = tls::server_name(&msg);
                let mut tls = TlsReassembler::default();
                let _ = tls.push(Utc::now(), (Endpoint::new(IpAddr::V4(ME.into()), None), Endpoint::new(IpAddr::V4(ROUTER.into()), None)), 0, &msg);
            }
        }
    }
}
