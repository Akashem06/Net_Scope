/************************************************************************************************
 * @file   flows.rs
 *
 * @brief  Per-connection traffic totals
 *
 * @date   2026-12-19
 * @author Aryan Kashem
 ************************************************************************************************/

//! Groups this machine's packets into flows, one per local endpoint, remote endpoint and
//! protocol. The local port keeps two sites behind one CDN address apart.

use std::collections::HashMap;

use super::evict_oldest;
use super::names::NameCache;
use crate::model::{CapturedPacket, Direction, Endpoint, Flow, NameSource, Observation, Protocol};

/// Max flows tracked, the longest idle is dropped past this
const MAX_FLOWS: usize = 16_384;

/// Local endpoint, remote endpoint and protocol
type FlowKey = (Endpoint, Endpoint, Protocol);

/// Flows between this machine and everything it talks to
#[derive(Default)]
pub struct FlowTable {
    /// Totals by connection
    flows: HashMap<FlowKey, Flow>,
}

impl FlowTable {
    /// Count a packet towards its flow, ignores ARP and traffic that is not ours
    pub fn ingest(&mut self, pkt: &CapturedPacket, names: &NameCache) {
        let (local, remote) = match pkt.direction {
            Direction::Outbound => (pkt.src, pkt.dst),
            Direction::Inbound => (pkt.dst, pkt.src),
            Direction::Local | Direction::Broadcast => return,
        };
        if pkt.protocol == Protocol::Arp {
            return;
        }

        let key = (local, remote, pkt.protocol);
        if !self.flows.contains_key(&key) {
            evict_oldest(&mut self.flows, MAX_FLOWS, |f| f.last_seen);
        }
        let flow = self.flows.entry(key).or_insert_with(|| Flow {
            local,
            remote,
            hostname: None,
            name_source: None,
            protocol: pkt.protocol,
            bytes_up: 0,
            bytes_down: 0,
            packets: 0,
            first_seen: pkt.timestamp,
            last_seen: pkt.timestamp,
        });

        if pkt.direction == Direction::Outbound {
            flow.bytes_up += u64::from(pkt.length);
        } else {
            flow.bytes_down += u64::from(pkt.length);
        }
        flow.packets += 1;
        flow.last_seen = pkt.timestamp;

        // SNI names this exact connection, DNS only says what the address was looked up as
        if let Some(Observation::TlsSni(name)) = &pkt.observation {
            flow.hostname = Some(name.clone());
            flow.name_source = Some(NameSource::Sni);
        } else if flow.hostname.is_none() {
            if let Some(name) = names.get(remote.ip) {
                flow.hostname = Some(name.to_string());
                flow.name_source = Some(NameSource::Dns);
            }
        }
    }

    /// All flows, most bytes first
    pub fn by_bytes(&self) -> Vec<&Flow> {
        let mut flows: Vec<&Flow> = self.flows.values().collect();
        flows.sort_by_key(|f| std::cmp::Reverse(f.bytes_up + f.bytes_down));
        flows
    }
}
