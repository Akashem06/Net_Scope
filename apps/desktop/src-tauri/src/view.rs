/************************************************************************************************
 * @file   view.rs
 *
 * @brief  Shapes sent to the frontend
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 ************************************************************************************************/

//! Everything here crosses IPC as JSON. Names and vendors come from other devices on the
//! network, so they are cleaned of control and bidi characters before they leave Rust.

use std::collections::HashSet;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use netscope_core::history::{DeviceRecord, Event, HostTotal, Network};
use netscope_core::{Device, DeviceKind, Flow, NameSource, NetState};
use serde::Serialize;

/// Max flows in one snapshot, the busiest ones
const MAX_FLOWS: usize = 300;

/// Live state, sent about once a second while recording
#[derive(Clone, Serialize)]
pub struct Snapshot {
    /// Source name, an interface or `mock`
    pub source: String,
    /// True when recording the mock stream into the demo database
    pub demo: bool,
    /// Network of the latest save, `None` until internet traffic is seen
    pub network: Option<Network>,
    /// Router hardware address, as soon as it is known
    pub gateway: Option<String>,
    /// Devices on the LAN, by address
    pub devices: Vec<DeviceView>,
    /// This machine's flows, most bytes first
    pub flows: Vec<FlowView>,
    /// Flows left out of `flows`
    pub flows_hidden: usize,
}

impl Snapshot {
    /// Build from the recorder state
    pub fn build(state: &NetState, network: Option<&Network>, source: &str, demo: bool) -> Self {
        let all_flows = state.flows();
        let ours: HashSet<IpAddr> = all_flows.iter().map(|f| f.local.ip).collect();
        let gateway = state.gateway().map(|g| g.mac.to_string());
        let devices = state
            .devices()
            .into_iter()
            .map(|d| DeviceView::new(d, gateway.as_deref(), &ours))
            .collect();
        let flows_hidden = all_flows.len().saturating_sub(MAX_FLOWS);
        let flows = all_flows
            .into_iter()
            .take(MAX_FLOWS)
            .map(FlowView::new)
            .collect();
        Self {
            source: source.to_string(),
            demo,
            network: network.map(clean_network),
            gateway,
            devices,
            flows,
            flows_hidden,
        }
    }
}

/// A device heard on the LAN
#[derive(Clone, Serialize)]
pub struct DeviceView {
    /// Hardware address
    pub mac: String,
    /// Addresses seen in use
    pub ips: Vec<String>,
    /// Announced name
    pub hostname: Option<String>,
    /// Vendor from the MAC prefix
    pub vendor: Option<String>,
    /// DHCP vendor class
    pub vendor_class: Option<String>,
    /// mDNS and SSDP services offered
    pub services: Vec<String>,
    /// Guessed category
    pub kind: DeviceKind,
    /// True for the router of this network
    pub is_router: bool,
    /// True for this machine
    pub is_me: bool,
    /// First time heard
    pub first_seen: DateTime<Utc>,
    /// Last time heard
    pub last_seen: DateTime<Utc>,
}

impl DeviceView {
    /// Tag the router and this machine
    fn new(d: &Device, gateway: Option<&str>, ours: &HashSet<IpAddr>) -> Self {
        let mac = d.mac.to_string();
        let is_me = d.ips.iter().any(|ip| ours.contains(ip));
        // We are the one machine whose type is certain
        let kind = match d.kind {
            DeviceKind::Unknown if is_me => DeviceKind::Computer,
            kind => kind,
        };
        Self {
            is_router: gateway == Some(mac.as_str()),
            is_me,
            kind,
            mac,
            ips: d.ips.iter().map(IpAddr::to_string).collect(),
            hostname: d.hostname.as_deref().map(clean),
            vendor: d.vendor.clone(),
            vendor_class: d.vendor_class.as_deref().map(clean),
            services: d.services.iter().map(|s| clean(s)).collect(),
            first_seen: d.first_seen,
            last_seen: d.last_seen,
        }
    }
}

/// One of this machine's connections
#[derive(Clone, Serialize)]
pub struct FlowView {
    /// Remote hostname, when known
    pub host: Option<String>,
    /// How the hostname was learned
    pub name_source: Option<NameSource>,
    /// Remote address
    pub remote: String,
    /// Remote port
    pub port: Option<u16>,
    /// Transport protocol, as TCP, UDP or IP47
    pub protocol: String,
    /// Bytes sent
    pub bytes_up: u64,
    /// Bytes received
    pub bytes_down: u64,
    /// Packets both ways
    pub packets: u64,
    /// Last time active
    pub last_seen: DateTime<Utc>,
}

impl FlowView {
    /// Flatten the remote end
    fn new(f: &Flow) -> Self {
        Self {
            host: f.hostname.as_deref().map(clean),
            name_source: f.name_source,
            remote: f.remote.ip.to_string(),
            port: f.remote.port,
            protocol: f.protocol.to_string(),
            bytes_up: f.bytes_up,
            bytes_down: f.bytes_down,
            packets: f.packets,
            last_seen: f.last_seen,
        }
    }
}

/// Stored history of one network
#[derive(Serialize)]
pub struct HistoryView {
    /// The network
    pub network: Network,
    /// Stored devices, empty unless trusted
    pub devices: Vec<DeviceRecord>,
    /// Busiest hosts over the chosen days
    pub top_hosts: Vec<HostTotal>,
    /// Latest events
    pub events: Vec<Event>,
}

impl HistoryView {
    /// Clean every name read back from the database
    pub fn new(
        network: Network,
        mut devices: Vec<DeviceRecord>,
        mut top_hosts: Vec<HostTotal>,
        mut events: Vec<Event>,
    ) -> Self {
        for d in &mut devices {
            d.hostname = d.hostname.as_deref().map(clean);
        }
        for h in &mut top_hosts {
            h.host = clean(&h.host);
        }
        for e in &mut events {
            e.message = clean(&e.message);
        }
        Self {
            network: clean_network(&network),
            devices,
            top_hosts,
            events,
        }
    }
}

/// Network with its user-given name cleaned
pub fn clean_network(n: &Network) -> Network {
    Network {
        name: n.name.as_deref().map(clean),
        ..n.clone()
    }
}

/// Drop control and bidi override characters. The page renders names as text, never HTML, but
/// a right-to-left override could still make `moc.knab` read as `bank.com`
fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_drops_bidi_and_control() {
        assert_eq!(clean("a\u{202e}b\x1b[2Jc\n"), "ab[2Jc");
        assert_eq!(clean("living-room tv"), "living-room tv");
    }
}
