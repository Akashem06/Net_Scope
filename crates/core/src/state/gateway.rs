/************************************************************************************************
 * @file   gateway.rs
 *
 * @brief  Identify the current network by its router's MAC
 *
 * @date   2026-12-19
 * @author Aryan Kashem
 ************************************************************************************************/

//! Packets from the internet reach us in frames sent by the router, so their source MAC is the
//! router's. That identifies the network passively, without asking the OS or probing anything.
//! A MAC can be forged, so this tells networks apart but does not authenticate them.

use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, Utc};

use crate::model::{CapturedPacket, Direction, MacAddr, Protocol};

/// Packets in a row from another router before we believe the network changed. Networks with
/// two routers alternate between them and never reach this
const SWITCH_AFTER: u32 = 20;

/// The router this machine is behind
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gateway {
    /// Router hardware address
    pub mac: MacAddr,
    /// Latest packet that came through it
    pub last_seen: DateTime<Utc>,
}

/// Follows which router internet traffic arrives from
#[derive(Default)]
pub struct GatewayTracker {
    /// First router seen, kept until the caller starts a fresh state
    current: Option<Gateway>,
    /// Packets in a row that came from a different router
    foreign_run: u32,
}

impl GatewayTracker {
    /// Update from one packet, ignores anything that did not come from the internet
    pub fn ingest(&mut self, pkt: &CapturedPacket) {
        let (Some(mac), IpAddr::V4(src)) = (pkt.src_mac, pkt.src.ip) else {
            return;
        };
        // Direction may be Local right after a move, when our known address is out of date
        let arrived = matches!(pkt.direction, Direction::Inbound | Direction::Local);
        if !arrived || pkt.protocol == Protocol::Arp || !is_public(src) {
            return;
        }

        let last_seen = pkt.timestamp;
        match &mut self.current {
            Some(gw) if gw.mac != mac => self.foreign_run += 1,
            current => {
                *current = Some(Gateway { mac, last_seen });
                self.foreign_run = 0;
            }
        }
    }

    /// The router, once any internet packet was seen
    pub fn current(&self) -> Option<Gateway> {
        self.current
    }

    /// True once traffic has clearly moved to another router
    pub fn changed(&self) -> bool {
        self.foreign_run >= SWITCH_AFTER
    }
}

/// True for IPv4 addresses that cannot be on the local segment
fn is_public(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    // 100.64.0.0/10 is carrier NAT space (RFC 6598), also used by some LANs and VPNs
    let shared = a == 100 && (64..128).contains(&b);
    !(shared
        || a == 0
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast())
}
