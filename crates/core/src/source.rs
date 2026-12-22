/************************************************************************************************
 * @file   source.rs
 *
 * @brief  Packet sources, live capture, file replay and a mock stream
 *
 * @date   2026-12-16
 * @author Aryan Kashem
 ************************************************************************************************/

//! A [`PacketSource`] yields parsed packets from some backend. [`PcapSource`] reads a live
//! interface or a .pcap file (behind the `pcap-backend` feature), [`MockSource`] replays a
//! canned stream for development without capture hardware.

use std::net::{IpAddr, Ipv4Addr};
use std::thread::sleep;
use std::time::{Duration, Instant};

use chrono::Utc;
use thiserror::Error;

use crate::model::{
    ArpInfo, ArpOp, CapturedPacket, DhcpInfo, DhcpMsgType, Direction, DnsMessage, DnsRecord,
    Endpoint, MacAddr, Observation, Protocol, RecordData, SsdpInfo,
};

/// Errors a packet source can raise
#[derive(Debug, Error)]
pub enum CaptureError {
    /// The underlying capture backend failed
    #[error("capture backend error: {0}")]
    Backend(String),
}

/// Result of pulling one packet from a source
pub type CaptureResult = Result<CapturedPacket, CaptureError>;

/// A stream of parsed packets
///
/// Implementations block in [`PacketSource::next_packet`] until a packet is available and
/// return `None` when the stream is exhausted.
pub trait PacketSource {
    /// Name of the source, such as an interface name, a file path or `"mock"`
    fn name(&self) -> &str;

    /// Block until the next packet, or `None` when the stream ends
    fn next_packet(&mut self) -> Option<CaptureResult>;

    /// End the stream once `deadline` passes, even if no packets arrive
    ///
    /// Ignored by sources that do not support it, like the mock stream.
    fn set_deadline(&mut self, _deadline: Instant) {}

    /// True for a live interface, which never ends on its own
    fn is_live(&self) -> bool {
        false
    }
}

/// A synthetic source that replays a small, realistic packet sequence on a delay
pub struct MockSource {
    /// The canned packets
    packets: Vec<CapturedPacket>,
    /// Index of the next packet to replay
    cursor: usize,
    /// Pause between packets
    delay: Duration,
}

impl MockSource {
    /// Build a mock source that waits `delay` between packets. Zero runs flat out, for tests
    pub fn new(delay: Duration) -> Self {
        Self {
            packets: canned_sequence(),
            cursor: 0,
            delay,
        }
    }
}

impl PacketSource for MockSource {
    fn name(&self) -> &str {
        "mock"
    }

    fn next_packet(&mut self) -> Option<CaptureResult> {
        let pkt = self.packets.get(self.cursor)?.clone();
        // Pace every packet after the first, so the stream looks live
        if self.cursor > 0 && !self.delay.is_zero() {
            sleep(self.delay);
        }
        self.cursor += 1;
        Some(Ok(pkt))
    }
}

/// Build one canned packet stamped with the current time
fn canned(
    src: Endpoint,
    dst: Endpoint,
    protocol: Protocol,
    length: u32,
    direction: Direction,
    src_mac: MacAddr,
    observation: Option<Observation>,
) -> CapturedPacket {
    CapturedPacket {
        timestamp: Utc::now(),
        src,
        dst,
        protocol,
        length,
        direction,
        src_mac: Some(src_mac),
        observation,
    }
}

/// A short, plausible capture covering every observation kind
fn canned_sequence() -> Vec<CapturedPacket> {
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    let ep = Endpoint::new;
    let me = v4(192, 168, 1, 52);
    let router = v4(192, 168, 1, 1);
    let cdn = v4(157, 240, 22, 35);
    let ms = v4(20, 190, 160, 14);
    let cast = v4(192, 168, 1, 31);
    let me_mac = MacAddr([0x02, 0, 0, 0, 0, 0x52]);
    let router_mac = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
    let cast_mac = MacAddr([0xf4, 0xf5, 0xd8, 0x00, 0x8f, 0x02]);
    let phone_mac = MacAddr([0x3c, 0x28, 0x6d, 0x01, 0x02, 0x03]);
    let record = |name: &str, ttl, data| DnsRecord {
        name: name.into(),
        ttl,
        data,
    };

    vec![
        canned(
            ep(me, Some(54213)),
            ep(router, Some(53)),
            Protocol::Udp,
            74,
            Direction::Outbound,
            me_mac,
            Some(Observation::Dns(DnsMessage {
                is_response: false,
                questions: vec!["instagram.com".into()],
                records: vec![],
            })),
        ),
        canned(
            ep(router, Some(53)),
            ep(me, Some(54213)),
            Protocol::Udp,
            190,
            Direction::Inbound,
            router_mac,
            Some(Observation::Dns(DnsMessage {
                is_response: true,
                questions: vec!["instagram.com".into()],
                records: vec![
                    record(
                        "instagram.com",
                        300,
                        RecordData::Cname("z-p42.instagram.com".into()),
                    ),
                    record(
                        "z-p42.instagram.com",
                        60,
                        RecordData::A(Ipv4Addr::new(157, 240, 22, 35)),
                    ),
                ],
            })),
        ),
        canned(
            ep(me, Some(51022)),
            ep(cdn, Some(443)),
            Protocol::Tcp,
            1514,
            Direction::Outbound,
            me_mac,
            Some(Observation::TlsSni("instagram.com".into())),
        ),
        canned(
            ep(me, Some(49880)),
            ep(ms, Some(443)),
            Protocol::Tcp,
            583,
            Direction::Outbound,
            me_mac,
            Some(Observation::TlsSni("v10.events.data.microsoft.com".into())),
        ),
        canned(
            ep(router, None),
            ep(me, None),
            Protocol::Arp,
            60,
            Direction::Broadcast,
            router_mac,
            Some(Observation::Arp(ArpInfo {
                op: ArpOp::Request,
                sender_mac: router_mac,
                sender_ip: Ipv4Addr::new(192, 168, 1, 1),
                target_mac: MacAddr([0; 6]),
                target_ip: Ipv4Addr::new(192, 168, 1, 52),
            })),
        ),
        canned(
            ep(cast, Some(5353)),
            ep(v4(224, 0, 0, 251), Some(5353)),
            Protocol::Udp,
            312,
            Direction::Broadcast,
            cast_mac,
            Some(Observation::Mdns(DnsMessage {
                is_response: true,
                questions: vec![],
                records: vec![
                    record(
                        "_googlecast._tcp.local",
                        120,
                        RecordData::Ptr("Chromecast-8f2._googlecast._tcp.local".into()),
                    ),
                    record(
                        "8f2.local",
                        120,
                        RecordData::A(Ipv4Addr::new(192, 168, 1, 31)),
                    ),
                ],
            })),
        ),
        canned(
            ep(router, Some(1900)),
            ep(v4(239, 255, 255, 250), Some(1900)),
            Protocol::Udp,
            298,
            Direction::Broadcast,
            router_mac,
            Some(Observation::Ssdp(SsdpInfo {
                method: "NOTIFY".into(),
                server: Some("Linux/5.4 UPnP/1.1 MiniUPnPd/2.2".into()),
                target: Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1".into()),
                usn: None,
                location: Some("http://192.168.1.1:5000/rootDesc.xml".into()),
            })),
        ),
        canned(
            ep(v4(0, 0, 0, 0), Some(68)),
            ep(v4(255, 255, 255, 255), Some(67)),
            Protocol::Udp,
            342,
            Direction::Broadcast,
            phone_mac,
            Some(Observation::Dhcp(DhcpInfo {
                msg_type: Some(DhcpMsgType::Request),
                client_mac: Some(phone_mac),
                hostname: Some("Pixel-8".into()),
                vendor_class: Some("android-dhcp-14".into()),
                requested_ip: Some(Ipv4Addr::new(192, 168, 1, 77)),
            })),
        ),
        // Last, so history can confirm which router the devices above were behind
        canned(
            ep(cdn, Some(443)),
            ep(me, Some(51022)),
            Protocol::Tcp,
            1514,
            Direction::Inbound,
            router_mac,
            None,
        ),
    ]
}

#[cfg(feature = "pcap-backend")]
pub use backend::{list_interfaces, InterfaceInfo, PcapSource};

/// Live and file capture over Npcap / libpcap, parsing each frame with [`crate::Parser`]
#[cfg(feature = "pcap-backend")]
mod backend {
    use std::net::IpAddr;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use chrono::{TimeZone, Utc};
    use pcap::{Activated, Capture, Device, Linktype};

    use super::{CaptureError, CaptureResult, PacketSource};
    use crate::parse::{LocalAddr, LocalNet, Parser};

    /// How often a live source re-reads this machine's addresses
    const REFRESH_LOCAL: Duration = Duration::from_secs(30);

    /// A capture interface and the addresses bound to it
    pub struct InterfaceInfo {
        /// Backend device name, e.g. `\Device\NPF_{...}`
        pub name: String,
        /// Human-readable description, when the backend provides one
        pub description: Option<String>,
        /// Addresses bound to the interface
        pub addresses: Vec<IpAddr>,
    }

    /// List the capture interfaces the backend can see
    ///
    /// # Errors
    /// Fails if Npcap / libpcap cannot enumerate devices.
    pub fn list_interfaces() -> Result<Vec<InterfaceInfo>, CaptureError> {
        let devices = Device::list().map_err(backend_err)?;
        Ok(devices
            .into_iter()
            .map(|d| InterfaceInfo {
                name: d.name,
                description: d.desc,
                addresses: d.addresses.into_iter().map(|a| a.addr).collect(),
            })
            .collect())
    }

    /// A packet source reading one interface or one capture file
    pub struct PcapSource {
        /// Open capture handle, live or offline
        cap: Capture<dyn Activated>,
        /// Interface name or file path
        name: String,
        /// Frame parser, owns the TLS reassembly state
        parser: Parser,
        /// When to end the stream, checked between reads
        deadline: Option<Instant>,
        /// When to re-read our addresses, `None` for files
        refresh_at: Option<Instant>,
    }

    impl PcapSource {
        /// Open `interface` for live capture
        ///
        /// Immediate mode delivers packets as they arrive. Not promiscuous, we only want this
        /// machine's traffic and the broadcasts every device already sends.
        ///
        /// # Errors
        /// Fails if the interface cannot be opened (missing Npcap, no admin rights) or is not
        /// an Ethernet link.
        pub fn open(interface: &str) -> Result<Self, CaptureError> {
            let local = local_net(interface);
            let cap = Capture::from_device(interface)
                .map_err(backend_err)?
                .immediate_mode(true)
                .promisc(false)
                .snaplen(65_535)
                .timeout(1_000)
                .open()
                .map_err(backend_err)?;
            let mut source = Self::from_capture(cap.into(), interface.to_string(), local)?;
            source.refresh_at = Some(Instant::now() + REFRESH_LOCAL);
            Ok(source)
        }

        /// Replay a .pcap or .pcapng file, classifying direction against `local`
        ///
        /// # Errors
        /// Fails if the file cannot be read or does not hold Ethernet frames.
        pub fn open_file(path: &Path, local: LocalNet) -> Result<Self, CaptureError> {
            let cap = Capture::from_file(path).map_err(backend_err)?;
            Self::from_capture(cap.into(), path.display().to_string(), local)
        }

        /// Re-read our addresses when due, they change with the network or a new lease
        fn refresh_local(&mut self) {
            if self.refresh_at.is_none_or(|at| Instant::now() < at) {
                return;
            }
            self.refresh_at = Some(Instant::now() + REFRESH_LOCAL);
            let local = local_net(&self.name);
            if !local.is_empty() {
                self.parser.set_local(local);
            }
        }

        /// Wrap an open capture, checking it carries Ethernet frames
        fn from_capture(
            cap: Capture<dyn Activated>,
            name: String,
            local: LocalNet,
        ) -> Result<Self, CaptureError> {
            let link = cap.get_datalink();
            if link != Linktype::ETHERNET {
                return Err(CaptureError::Backend(format!(
                    "{name} has link type {}, net_scope reads Ethernet frames only",
                    link.0
                )));
            }
            Ok(Self {
                cap,
                name,
                parser: Parser::new(local),
                deadline: None,
                refresh_at: None,
            })
        }
    }

    impl PacketSource for PcapSource {
        fn name(&self) -> &str {
            &self.name
        }

        fn next_packet(&mut self) -> Option<CaptureResult> {
            // Loop past read timeouts and frames the parser skips, so callers only see packets
            loop {
                // Reads time out every second, so a silent network still reaches this
                if self.deadline.is_some_and(|d| Instant::now() >= d) {
                    return None;
                }
                self.refresh_local();
                let packet = match self.cap.next_packet() {
                    Ok(p) => p,
                    Err(pcap::Error::TimeoutExpired) => continue,
                    Err(pcap::Error::NoMorePackets) => return None,
                    Err(e) => return Some(Err(backend_err(e))),
                };
                let tv = packet.header.ts;
                let Some(ts) = Utc
                    .timestamp_opt(tv.tv_sec as i64, (tv.tv_usec as u32).saturating_mul(1_000))
                    .single()
                else {
                    continue;
                };
                if let Some(parsed) = self.parser.parse_frame(ts, packet.header.len, packet.data) {
                    return Some(Ok(parsed));
                }
            }
        }

        fn set_deadline(&mut self, deadline: Instant) {
            self.deadline = Some(deadline);
        }

        fn is_live(&self) -> bool {
            // Only live captures re-read their addresses
            self.refresh_at.is_some()
        }
    }

    /// Addresses and netmasks bound to `interface`, used to decide packet direction
    fn local_net(interface: &str) -> LocalNet {
        let addrs = Device::list()
            .ok()
            .into_iter()
            .flatten()
            .find(|d| d.name == interface)
            .map(|d| {
                d.addresses
                    .into_iter()
                    .map(|a| LocalAddr {
                        ip: a.addr,
                        netmask: a.netmask,
                    })
                    .collect()
            })
            .unwrap_or_default();
        LocalNet::new(addrs)
    }

    /// Wrap a pcap error
    fn backend_err(e: pcap::Error) -> CaptureError {
        CaptureError::Backend(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_source_yields_then_ends() {
        let mut src = MockSource::new(Duration::ZERO);
        let mut count = 0;
        while let Some(item) = src.next_packet() {
            item.unwrap();
            count += 1;
        }
        assert_eq!(count, 9);
        assert!(src.next_packet().is_none());
    }
}
