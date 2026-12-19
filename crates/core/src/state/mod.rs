/************************************************************************************************
 * @file   mod.rs
 *
 * @brief  Network state built from the packet stream
 *
 * @date   2026-12-19
 * @author Aryan Kashem
 ************************************************************************************************/

//! The state layer. [`NetState`] folds parsed packets into a device census and a flow table.
//!
//! Anyone on the LAN can invent MACs and names, so every table has a size cap and drops its
//! least recently seen entry once full.

mod devices;
mod flows;
mod names;
mod oui;

use std::collections::HashMap;
use std::hash::Hash;

use chrono::{DateTime, Utc};

use crate::model::{CapturedPacket, Device, Flow, Observation};
use devices::DeviceTable;
use flows::FlowTable;
use names::NameCache;

/// Everything learned from a packet stream so far
#[derive(Default)]
pub struct NetState {
    /// Hostnames by address, from DNS answers
    names: NameCache,
    /// This machine's connections
    flows: FlowTable,
    /// Devices on the local segment
    devices: DeviceTable,
}

impl NetState {
    /// Fold one packet into the state
    pub fn ingest(&mut self, pkt: &CapturedPacket) {
        if let Some(Observation::Dns(msg)) = &pkt.observation {
            self.names.learn(pkt.timestamp, msg);
        }
        self.flows.ingest(pkt, &self.names);
        self.devices.ingest(pkt);
    }

    /// This machine's flows, most bytes first
    pub fn flows(&self) -> Vec<&Flow> {
        self.flows.by_bytes()
    }

    /// Devices heard on the LAN, sorted by address
    pub fn devices(&self) -> Vec<&Device> {
        self.devices.by_ip()
    }
}

/// Make room for one more entry by dropping the least recently seen, if `map` is full
fn evict_oldest<K, V>(map: &mut HashMap<K, V>, max: usize, seen: impl Fn(&V) -> DateTime<Utc>)
where
    K: Eq + Hash + Clone,
{
    if map.len() < max {
        return;
    }
    let oldest = map
        .iter()
        .min_by_key(|(_, v)| seen(v))
        .map(|(k, _)| k.clone());
    if let Some(key) = oldest {
        map.remove(&key);
    }
}

#[cfg(test)]
mod tests;
