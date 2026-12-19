/************************************************************************************************
 * @file   devices.rs
 *
 * @brief  Device census from broadcast announcements
 *
 * @date   2026-12-19
 * @author Aryan Kashem
 ************************************************************************************************/

//! One entry per MAC, built only from ARP and broadcast or multicast traffic. Ordinary unicast
//! is no evidence, since packets from the internet carry the router's MAC and would make every
//! website look like the router.
//!
//! Everything here is self-reported and unauthenticated. Any device can claim any name or
//! address, so treat the census as a description, not as proof of identity.

use std::collections::HashMap;
use std::net::IpAddr;

use chrono::{DateTime, Utc};

use super::{evict_oldest, oui};
use crate::model::{
    ArpOp, CapturedPacket, Device, DeviceKind, DhcpInfo, DhcpMsgType, Direction, DnsMessage,
    MacAddr, Observation, RecordData, SsdpInfo,
};

/// Max devices tracked, the longest silent is dropped past this
const MAX_DEVICES: usize = 4096;
/// Max addresses kept per device
const MAX_IPS: usize = 16;
/// Max services kept per device
const MAX_SERVICES: usize = 32;
/// Max length of a stored service name in bytes
const MAX_SERVICE_LEN: usize = 128;

/// Devices heard on the local segment
#[derive(Default)]
pub struct DeviceTable {
    /// Devices by hardware address
    devices: HashMap<MacAddr, Device>,
}

impl DeviceTable {
    /// Update the census from one packet, ignores ordinary unicast
    pub fn ingest(&mut self, pkt: &CapturedPacket) {
        let ts = pkt.timestamp;

        if let Some(Observation::Arp(arp)) = &pkt.observation {
            if !matches!(arp.op, ArpOp::Other(_)) {
                self.bind(ts, arp.sender_mac, IpAddr::V4(arp.sender_ip));
            }
            return;
        }
        if pkt.direction != Direction::Broadcast {
            return;
        }

        // DHCP names its client in the payload, the sender may be a server or relay
        if let Some(Observation::Dhcp(dhcp)) = &pkt.observation {
            self.learn_dhcp(ts, dhcp);
            return;
        }

        let Some(mac) = pkt.src_mac else { return };
        self.bind(ts, mac, pkt.src.ip);
        let Some(device) = self.devices.get_mut(&mac) else {
            return;
        };
        match &pkt.observation {
            Some(Observation::Mdns(msg)) => learn_mdns(device, msg, pkt.src.ip),
            Some(Observation::Ssdp(ssdp)) => learn_ssdp(device, ssdp),
            _ => {}
        }
        device.kind = guess_kind(device);
    }

    /// All devices, sorted by address with addressless ones last
    pub fn by_ip(&self) -> Vec<&Device> {
        let mut devices: Vec<&Device> = self.devices.values().collect();
        devices.sort_by_key(|d| (d.ips.is_empty(), d.ips.iter().min().copied(), d.mac.0));
        devices
    }

    /// Record that `mac` is using `ip`, and take the address from any previous holder
    fn bind(&mut self, ts: DateTime<Utc>, mac: MacAddr, ip: IpAddr) {
        if self.touch(ts, mac).is_none() || ip.is_unspecified() {
            return;
        }
        for device in self.devices.values_mut().filter(|d| d.mac != mac) {
            device.ips.retain(|&held| held != ip);
        }
        if let Some(device) = self.devices.get_mut(&mac) {
            push_capped(&mut device.ips, ip, MAX_IPS);
        }
    }

    /// Find or create a device and mark it seen, `None` if `mac` cannot belong to one
    fn touch(&mut self, ts: DateTime<Utc>, mac: MacAddr) -> Option<&mut Device> {
        if mac.is_group() || mac == MacAddr([0; 6]) {
            return None;
        }
        if !self.devices.contains_key(&mac) {
            evict_oldest(&mut self.devices, MAX_DEVICES, |d| d.last_seen);
        }
        let device = self.devices.entry(mac).or_insert_with(|| Device {
            mac,
            ips: Vec::new(),
            hostname: None,
            vendor: oui::vendor(mac).map(str::to_string),
            vendor_class: None,
            services: Vec::new(),
            kind: DeviceKind::Unknown,
            first_seen: ts,
            last_seen: ts,
        });
        device.last_seen = ts;
        Some(device)
    }

    /// Learn a client's name and OS hint from its own DHCP messages
    fn learn_dhcp(&mut self, ts: DateTime<Utc>, dhcp: &DhcpInfo) {
        let from_client = matches!(
            dhcp.msg_type,
            Some(DhcpMsgType::Discover | DhcpMsgType::Request | DhcpMsgType::Inform)
        );
        let Some(mac) = dhcp.client_mac.filter(|_| from_client) else {
            return;
        };
        // The requested address is only a wish, ARP confirms it once the lease is granted
        let Some(device) = self.touch(ts, mac) else {
            return;
        };
        if dhcp.hostname.is_some() {
            device.hostname.clone_from(&dhcp.hostname);
        }
        if dhcp.vendor_class.is_some() {
            device.vendor_class.clone_from(&dhcp.vendor_class);
        }
        device.kind = guess_kind(device);
    }
}

/// Learn the services and name a device announces over mDNS
///
/// Only responses count. A query names what the sender is looking for, and may list records
/// it already knows about other devices.
fn learn_mdns(device: &mut Device, msg: &DnsMessage, src: IpAddr) {
    if !msg.is_response {
        return;
    }
    for record in &msg.records {
        let ip = match &record.data {
            RecordData::Ptr(_) => {
                if let Some(service) = service_type(&record.name) {
                    push_service(device, service);
                }
                continue;
            }
            RecordData::A(ip) => IpAddr::V4(*ip),
            RecordData::Aaaa(ip) => IpAddr::V6(*ip),
            _ => continue,
        };
        // Take the name only for the sender's own address, not one it repeats for others
        if ip == src && device.hostname.is_none() {
            device.hostname = Some(record.name.clone());
        }
    }
}

/// Learn the device or service type from an SSDP announcement
///
/// Only NOTIFY counts, the target of an M-SEARCH is what the sender is looking for.
fn learn_ssdp(device: &mut Device, ssdp: &SsdpInfo) {
    let target = ssdp.target.as_deref().filter(|t| t.starts_with("urn:"));
    if let ("NOTIFY", Some(target)) = (ssdp.method.as_str(), target) {
        push_service(device, target.to_string());
    }
}

/// Service type of an mDNS owner name, `_ipp._tcp.local` gives `_ipp._tcp`
fn service_type(name: &str) -> Option<String> {
    let mut labels = name.split('.');
    let (service, proto) = (labels.next()?, labels.next()?);
    let valid =
        service.starts_with('_') && service != "_services" && matches!(proto, "_tcp" | "_udp");
    valid.then(|| format!("{service}.{proto}"))
}

/// Add a service within the size caps
fn push_service(device: &mut Device, service: String) {
    if service.len() <= MAX_SERVICE_LEN {
        push_capped(&mut device.services, service, MAX_SERVICES);
    }
}

/// Append a new item, dropping the oldest once `max` are held
fn push_capped<T: PartialEq>(items: &mut Vec<T>, item: T, max: usize) {
    if items.contains(&item) {
        return;
    }
    if items.len() >= max {
        items.remove(0);
    }
    items.push(item);
}

/// Guess a category from announced services, name and DHCP vendor class
fn guess_kind(device: &Device) -> DeviceKind {
    let offers = |needles: &[&str]| {
        device
            .services
            .iter()
            .any(|s| needles.iter().any(|n| s.contains(n)))
    };
    let class = device.vendor_class.as_deref().unwrap_or_default();
    let name = device.hostname.as_deref().unwrap_or_default();
    let name = name.to_ascii_lowercase();
    let named = |needles: &[&str]| needles.iter().any(|n| name.contains(n));

    if offers(&["InternetGatewayDevice"]) {
        return DeviceKind::Router;
    }
    if offers(&[
        "_ipp.",
        "_ipps.",
        "_printer.",
        "_pdl-datastream.",
        ":Printer:",
    ]) {
        return DeviceKind::Printer;
    }
    // Ahead of media, Apple computers, phones and tablets can offer AirPlay too
    if named(&["iphone", "ipad"]) {
        return DeviceKind::Phone;
    }
    if named(&["macbook", "imac"]) {
        return DeviceKind::Computer;
    }
    if offers(&["_smb.", "_ssh.", "_workstation.", "_rfb."]) || class.starts_with("MSFT") {
        return DeviceKind::Computer;
    }
    // Ahead of phones, Android TVs share the Android vendor class
    if offers(&["_googlecast.", "_airplay.", "_raop."])
        || offers(&[":MediaRenderer:", ":MediaServer:"])
    {
        return DeviceKind::MediaDevice;
    }
    if offers(&["_hap.", "_matter.", "_hue.", "_esphomelib."]) {
        return DeviceKind::Iot;
    }
    if offers(&["_apple-mobdev2."]) || class.starts_with("android-dhcp") {
        return DeviceKind::Phone;
    }
    DeviceKind::Unknown
}
