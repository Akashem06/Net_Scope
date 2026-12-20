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

use chrono::{DateTime, Utc};

use super::evict_oldest;
use super::names::NameCache;
use crate::model::{CapturedPacket, Direction, Endpoint, Flow, NameSource, Observation, Protocol};

/// Max flows tracked, the longest idle is dropped past this
const MAX_FLOWS: usize = 16_384;

/// Local endpoint, remote endpoint and protocol
type FlowKey = (Endpoint, Endpoint, Protocol);

/// Bytes exchanged with one host since they were last collected
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Traffic {
    /// Hostname, or the address when no name was seen
    pub host: String,
    /// Bytes sent by this machine
    pub bytes_up: u64,
    /// Bytes received by this machine
    pub bytes_down: u64,
    /// Latest activity
    pub last_seen: DateTime<Utc>,
}

/// A flow plus how much of it was already collected
struct Tracked {
    /// Running totals
    flow: Flow,
    /// Part of `bytes_up` already collected
    taken_up: u64,
    /// Part of `bytes_down` already collected
    taken_down: u64,
}

/// Flows between this machine and everything it talks to
#[derive(Default)]
pub struct FlowTable {
    /// Totals by connection
    flows: HashMap<FlowKey, Tracked>,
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
            evict_oldest(&mut self.flows, MAX_FLOWS, |t| t.flow.last_seen);
        }
        let tracked = self.flows.entry(key).or_insert_with(|| Tracked {
            taken_up: 0,
            taken_down: 0,
            flow: Flow {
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
            },
        });
        let flow = &mut tracked.flow;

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

    /// Collect the traffic counted since the previous call, one entry per active flow
    pub fn take_traffic(&mut self) -> Vec<Traffic> {
        let mut out = Vec::new();
        for t in self.flows.values_mut() {
            let bytes_up = t.flow.bytes_up - t.taken_up;
            let bytes_down = t.flow.bytes_down - t.taken_down;
            if bytes_up + bytes_down == 0 {
                continue;
            }
            t.taken_up = t.flow.bytes_up;
            t.taken_down = t.flow.bytes_down;
            let host = t.flow.hostname.clone();
            out.push(Traffic {
                host: host.unwrap_or_else(|| t.flow.remote.ip.to_string()),
                bytes_up,
                bytes_down,
                last_seen: t.flow.last_seen,
            });
        }
        out
    }

    /// All flows, most bytes first
    pub fn by_bytes(&self) -> Vec<&Flow> {
        let mut flows: Vec<&Flow> = self.flows.values().map(|t| &t.flow).collect();
        flows.sort_by_key(|f| std::cmp::Reverse(f.bytes_up + f.bytes_down));
        flows
    }
}
