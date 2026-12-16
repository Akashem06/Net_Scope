//! Packet sources. A [`PacketSource`] yields parsed packets from some backend: a
//! live network interface ([`PcapSource`], behind the `pcap-backend` feature) or a
//! mock stream ([`MockSource`]) for development without capture hardware.

use std::net::{IpAddr, Ipv4Addr};
use std::thread::sleep;
use std::time::Duration;

use chrono::Utc;
use thiserror::Error;

use crate::model::{CapturedPacket, Direction, Endpoint, Protocol};

/// Errors a packet source can raise.
#[derive(Debug, Error)]
pub enum CaptureError {
    /// The underlying capture backend failed.
    #[error("capture backend error: {0}")]
    Backend(String),
}

/// Result of pulling one packet from a source.
pub type CaptureResult = Result<CapturedPacket, CaptureError>;

/// A stream of parsed packets. Implementations block in [`PacketSource::next_packet`]
/// until a packet is available and return `None` when the stream is exhausted.
pub trait PacketSource {
    /// Name of the source, such as an interface name or `"mock"`.
    fn name(&self) -> &str;

    /// Block until the next packet, or `None` when the stream ends.
    fn next_packet(&mut self) -> Option<CaptureResult>;
}

/// A synthetic source that replays a small, realistic packet sequence on a delay.
/// Lets the pipeline, CLI and UI run before the live backend exists.
pub struct MockSource {
    packets: Vec<CapturedPacket>,
    cursor: usize,
    delay: Duration,
}

impl MockSource {
    /// Build a mock source that waits `delay` between packets. A zero delay runs
    /// flat out, which suits tests.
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
        if self.cursor >= self.packets.len() {
            return None;
        }
        // Pace every packet after the first, so the stream looks live
        if self.cursor > 0 && !self.delay.is_zero() {
            sleep(self.delay);
        }
        let pkt = self.packets[self.cursor].clone();
        self.cursor += 1;
        Some(Ok(pkt))
    }
}

/// A short, plausible capture: a DNS lookup, an HTTPS flow, OS telemetry, and two
/// local device announcements. Enough to exercise rendering and classification.
fn canned_sequence() -> Vec<CapturedPacket> {
    let me = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 52));
    let router = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    let cdn = IpAddr::V4(Ipv4Addr::new(157, 240, 22, 35));
    let ms = IpAddr::V4(Ipv4Addr::new(20, 190, 160, 14));
    let mdns = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251));
    let ssdp = IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250));
    let chromecast = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 31));
    let now = Utc::now();

    vec![
        CapturedPacket {
            timestamp: now,
            src: Endpoint::new(me, Some(54213)),
            dst: Endpoint::new(router, Some(53)),
            protocol: Protocol::Udp,
            length: 74,
            direction: Direction::Outbound,
            hostname: Some("instagram.com".into()),
        },
        CapturedPacket {
            timestamp: now,
            src: Endpoint::new(router, Some(53)),
            dst: Endpoint::new(me, Some(54213)),
            protocol: Protocol::Udp,
            length: 190,
            direction: Direction::Inbound,
            hostname: Some("instagram.com".into()),
        },
        CapturedPacket {
            timestamp: now,
            src: Endpoint::new(me, Some(51022)),
            dst: Endpoint::new(cdn, Some(443)),
            protocol: Protocol::Tcp,
            length: 583,
            direction: Direction::Outbound,
            hostname: Some("instagram.com".into()),
        },
        CapturedPacket {
            timestamp: now,
            src: Endpoint::new(me, Some(49880)),
            dst: Endpoint::new(ms, Some(443)),
            protocol: Protocol::Tcp,
            length: 517,
            direction: Direction::Outbound,
            hostname: Some("telemetry.microsoft.com".into()),
        },
        CapturedPacket {
            timestamp: now,
            src: Endpoint::new(chromecast, Some(5353)),
            dst: Endpoint::new(mdns, Some(5353)),
            protocol: Protocol::Udp,
            length: 312,
            direction: Direction::Broadcast,
            hostname: Some("Chromecast-8f2.local".into()),
        },
        CapturedPacket {
            timestamp: now,
            src: Endpoint::new(router, Some(1900)),
            dst: Endpoint::new(ssdp, Some(1900)),
            protocol: Protocol::Udp,
            length: 298,
            direction: Direction::Broadcast,
            hostname: Some("router.local".into()),
        },
    ]
}

#[cfg(feature = "pcap-backend")]
pub use backend::{list_interfaces, InterfaceInfo, PcapSource};

/// Live capture over Npcap/libpcap, parsing each frame into a [`CapturedPacket`].
#[cfg(feature = "pcap-backend")]
mod backend {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use chrono::{TimeZone, Utc};
    use etherparse::{NetSlice, SlicedPacket, TransportSlice};
    use pcap::{Active, Capture, Device};

    use super::{CaptureError, CaptureResult, PacketSource};
    use crate::model::{CapturedPacket, Direction, Endpoint, Protocol};

    /// A capture interface and the addresses bound to it.
    pub struct InterfaceInfo {
        /// Backend device name, e.g. `\Device\NPF_{...}`
        pub name: String,
        /// Human-readable description, when the backend provides one
        pub description: Option<String>,
        /// Addresses bound to the interface
        pub addresses: Vec<IpAddr>,
    }

    /// List the capture interfaces the backend can see.
    pub fn list_interfaces() -> Result<Vec<InterfaceInfo>, CaptureError> {
        let devices = Device::list().map_err(|e| CaptureError::Backend(e.to_string()))?;
        Ok(devices
            .into_iter()
            .map(|d| InterfaceInfo {
                name: d.name,
                description: d.desc,
                addresses: d.addresses.into_iter().map(|a| a.addr).collect(),
            })
            .collect())
    }

    /// A live packet source reading from one interface.
    pub struct PcapSource {
        cap: Capture<Active>,
        name: String,
        local_ips: Vec<IpAddr>,
    }

    impl PcapSource {
        /// Open `interface` for capture in immediate mode (packets delivered as they
        /// arrive). Not promiscuous: we only want this machine's traffic and the
        /// broadcasts every device already sends.
        pub fn open(interface: &str) -> Result<Self, CaptureError> {
            let local_ips = local_addresses(interface);
            let cap = Capture::from_device(interface)
                .map_err(|e| CaptureError::Backend(e.to_string()))?
                .immediate_mode(true)
                .promisc(false)
                .snaplen(65_535)
                .timeout(1_000)
                .open()
                .map_err(|e| CaptureError::Backend(e.to_string()))?;
            Ok(Self {
                cap,
                name: interface.to_string(),
                local_ips,
            })
        }

        /// Classify a packet's direction relative to this machine.
        fn direction(&self, src: IpAddr, dst: IpAddr) -> Direction {
            if dst.is_multicast() || is_broadcast(dst) {
                return Direction::Broadcast;
            }
            match (self.local_ips.contains(&src), self.local_ips.contains(&dst)) {
                (true, false) => Direction::Outbound,
                (false, true) => Direction::Inbound,
                _ => Direction::Local,
            }
        }

        /// Parse one raw frame into a summary, or `None` if it is not IP traffic.
        /// Takes owned header fields so the capture's packet borrow can be released
        /// before we touch `&self`. Non-IP frames (e.g. ARP) yield `None` here.
        fn parse(
            &self,
            tv_sec: i64,
            tv_usec: i64,
            len: u32,
            data: &[u8],
        ) -> Option<CapturedPacket> {
            let timestamp = Utc
                .timestamp_opt(tv_sec, (tv_usec as u32) * 1_000)
                .single()?;

            let sliced = SlicedPacket::from_ethernet(data).ok()?;
            let (src_ip, dst_ip) = match sliced.net? {
                NetSlice::Ipv4(ip) => {
                    let h = ip.header();
                    (
                        IpAddr::V4(Ipv4Addr::from(h.source())),
                        IpAddr::V4(Ipv4Addr::from(h.destination())),
                    )
                }
                NetSlice::Ipv6(ip) => {
                    let h = ip.header();
                    (
                        IpAddr::V6(Ipv6Addr::from(h.source())),
                        IpAddr::V6(Ipv6Addr::from(h.destination())),
                    )
                }
            };

            let (protocol, sport, dport) = match sliced.transport {
                Some(TransportSlice::Tcp(t)) => (
                    Protocol::Tcp,
                    Some(t.source_port()),
                    Some(t.destination_port()),
                ),
                Some(TransportSlice::Udp(u)) => (
                    Protocol::Udp,
                    Some(u.source_port()),
                    Some(u.destination_port()),
                ),
                Some(TransportSlice::Icmpv4(_)) | Some(TransportSlice::Icmpv6(_)) => {
                    (Protocol::Icmp, None, None)
                }
                None => (Protocol::Other(0), None, None),
            };

            Some(CapturedPacket {
                timestamp,
                src: Endpoint::new(src_ip, sport),
                dst: Endpoint::new(dst_ip, dport),
                protocol,
                length: len,
                direction: self.direction(src_ip, dst_ip),
                hostname: None,
            })
        }
    }

    impl PacketSource for PcapSource {
        fn name(&self) -> &str {
            &self.name
        }

        fn next_packet(&mut self) -> Option<CaptureResult> {
            // Loop past read timeouts and non-IP frames so the caller only sees packets
            loop {
                // Copy the fields we need, then drop the packet so its borrow of
                // self.cap ends before parse() borrows &self.
                let (tv_sec, tv_usec, len, data) = match self.cap.next_packet() {
                    Ok(packet) => (
                        packet.header.ts.tv_sec as i64,
                        packet.header.ts.tv_usec as i64,
                        packet.header.len,
                        packet.data.to_vec(),
                    ),
                    Err(pcap::Error::TimeoutExpired) => continue,
                    Err(e) => return Some(Err(CaptureError::Backend(e.to_string()))),
                };
                if let Some(parsed) = self.parse(tv_sec, tv_usec, len, &data) {
                    return Some(Ok(parsed));
                }
            }
        }
    }

    /// Addresses bound to `interface`, used to decide packet direction.
    fn local_addresses(interface: &str) -> Vec<IpAddr> {
        Device::list()
            .ok()
            .into_iter()
            .flatten()
            .find(|d| d.name == interface)
            .map(|d| d.addresses.into_iter().map(|a| a.addr).collect())
            .unwrap_or_default()
    }

    /// True for the limited IPv4 broadcast address.
    fn is_broadcast(ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V4(v4) if v4 == Ipv4Addr::BROADCAST)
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
            assert!(item.is_ok());
            count += 1;
        }
        assert_eq!(count, 6);
        assert!(src.next_packet().is_none());
    }
}
