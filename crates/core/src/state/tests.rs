/************************************************************************************************
 * @file   tests.rs
 *
 * @brief  State layer tests
 *
 * @date   2026-12-19
 * @author Aryan Kashem
 ************************************************************************************************/

//! Drives [`NetState`] with hand-built packets and the mock stream

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use super::*;
use crate::model::{
    ArpInfo, ArpOp, DeviceKind, Direction, DnsMessage, DnsRecord, Endpoint, MacAddr, NameSource,
    Protocol, RecordData, SsdpInfo,
};
use crate::source::{MockSource, PacketSource};

/// This machine
const ME: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 52);
/// Another device on the LAN
const PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 31);
/// A CDN address shared by several sites
const CDN: Ipv4Addr = Ipv4Addr::new(104, 20, 23, 154);
/// MAC of this machine
const ME_MAC: MacAddr = MacAddr([0x14, 0xd4, 0x24, 0, 0, 1]);
/// MAC of the LAN device
const PEER_MAC: MacAddr = MacAddr([0xf4, 0xf5, 0xd8, 0, 0, 1]);
/// MAC of the router
const ROUTER_MAC: MacAddr = MacAddr([0x48, 0x96, 0xd9, 0, 0, 1]);

/// Build a 100 byte UDP packet
fn packet(
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    direction: Direction,
    src_mac: MacAddr,
    observation: Option<Observation>,
) -> CapturedPacket {
    CapturedPacket {
        timestamp: Utc::now(),
        src: Endpoint::new(src.0.into(), Some(src.1)),
        dst: Endpoint::new(dst.0.into(), Some(dst.1)),
        protocol: Protocol::Udp,
        length: 100,
        direction,
        src_mac: Some(src_mac),
        observation,
    }
}

/// Build a packet from this machine's `port` to the CDN
fn to_cdn(port: u16, observation: Option<Observation>) -> CapturedPacket {
    packet(
        (ME, port),
        (CDN, 443),
        Direction::Outbound,
        ME_MAC,
        observation,
    )
}

/// Build a packet from the CDN to this machine's `port`, relayed by the router
fn from_cdn(port: u16) -> CapturedPacket {
    packet((CDN, 443), (ME, port), Direction::Inbound, ROUTER_MAC, None)
}

/// Build an ARP reply saying `ip` is at `mac`
fn arp(ip: Ipv4Addr, mac: MacAddr) -> CapturedPacket {
    let obs = Observation::Arp(ArpInfo {
        op: ArpOp::Reply,
        sender_mac: mac,
        sender_ip: ip,
        target_mac: ME_MAC,
        target_ip: ME,
    });
    let mut pkt = packet((ip, 0), (ME, 0), Direction::Inbound, mac, Some(obs));
    pkt.protocol = Protocol::Arp;
    pkt
}

/// Build an mDNS packet from the LAN device
fn mdns(is_response: bool, records: Vec<(&str, RecordData)>) -> CapturedPacket {
    let to_record = |(name, data): (&str, RecordData)| DnsRecord {
        name: name.into(),
        ttl: 120,
        data,
    };
    let obs = Observation::Mdns(DnsMessage {
        is_response,
        questions: vec![],
        records: records.into_iter().map(to_record).collect(),
    });
    let group = (Ipv4Addr::new(224, 0, 0, 251), 5353);
    packet(
        (PEER, 5353),
        group,
        Direction::Broadcast,
        PEER_MAC,
        Some(obs),
    )
}

/// Build a DNS answer mapping `name` to the CDN address
fn dns_answer(name: &str) -> CapturedPacket {
    let obs = Observation::Dns(DnsMessage {
        is_response: true,
        questions: vec![name.into()],
        records: vec![DnsRecord {
            name: name.into(),
            ttl: 60,
            data: RecordData::A(CDN),
        }],
    });
    let router = (Ipv4Addr::new(192, 168, 1, 1), 53);
    packet(
        router,
        (ME, 50000),
        Direction::Inbound,
        ROUTER_MAC,
        Some(obs),
    )
}

#[test]
fn mock_stream_fills_both_tables() {
    let mut state = NetState::default();
    let mut src = MockSource::new(Duration::ZERO);
    while let Some(Ok(pkt)) = src.next_packet() {
        state.ingest(&pkt);
    }

    let devices = state.devices();
    let kinds: Vec<_> = devices.iter().map(|d| d.kind).collect();
    let expected = [
        DeviceKind::Router,
        DeviceKind::MediaDevice,
        DeviceKind::Phone,
    ];
    assert_eq!(kinds, expected);
    assert_eq!(devices[1].hostname.as_deref(), Some("8f2.local"));
    // The phone asked for an address, but nothing confirmed it yet
    assert_eq!(devices[2].hostname.as_deref(), Some("Pixel-8"));
    assert!(devices[2].ips.is_empty());
    assert_eq!(state.flows().len(), 3);
}

#[test]
fn flow_sums_both_directions_and_uses_dns_name() {
    let mut state = NetState::default();
    state.ingest(&dns_answer("a.com"));
    state.ingest(&to_cdn(6000, None));
    state.ingest(&from_cdn(6000));
    state.ingest(&from_cdn(6000));

    let flow = state.flows()[0];
    let totals = (flow.bytes_up, flow.bytes_down, flow.packets);
    assert_eq!(totals, (100, 200, 3));
    assert_eq!(flow.hostname.as_deref(), Some("a.com"));
    assert_eq!(flow.name_source, Some(NameSource::Dns));
}

#[test]
fn sni_beats_dns_and_keeps_shared_addresses_apart() {
    let mut state = NetState::default();
    state.ingest(&dns_answer("a.com"));
    state.ingest(&dns_answer("b.com"));
    let sites = [(6000, "a.com"), (6001, "b.com")];
    for (port, name) in sites {
        // The first packet is labeled from DNS, then SNI corrects it
        state.ingest(&to_cdn(port, None));
        state.ingest(&to_cdn(port, Some(Observation::TlsSni(name.into()))));
    }

    let flows = state.flows();
    for (port, name) in sites {
        let flow = flows.iter().find(|f| f.local.port == Some(port)).unwrap();
        assert_eq!(flow.hostname.as_deref(), Some(name));
        assert_eq!(flow.name_source, Some(NameSource::Sni));
    }
}

#[test]
fn internet_traffic_does_not_create_devices() {
    let mut state = NetState::default();
    state.ingest(&from_cdn(6000));
    assert!(state.devices().is_empty());
}

#[test]
fn searching_for_a_service_is_not_offering_it() {
    let ptr = RecordData::Ptr("TV._googlecast._tcp.local".into());
    let search = Observation::Ssdp(SsdpInfo {
        method: "M-SEARCH".into(),
        server: None,
        target: Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1".into()),
        usn: None,
        location: None,
    });
    let group = (Ipv4Addr::new(239, 255, 255, 250), 1900);
    let mut state = NetState::default();
    state.ingest(&mdns(false, vec![("_googlecast._tcp.local", ptr)]));
    state.ingest(&packet(
        (PEER, 50000),
        group,
        Direction::Broadcast,
        PEER_MAC,
        Some(search),
    ));

    let device = state.devices()[0];
    assert!(device.services.is_empty());
    assert_eq!(device.kind, DeviceKind::Unknown);
}

#[test]
fn mdns_names_only_the_sender() {
    let other = RecordData::A(Ipv4Addr::new(192, 168, 1, 99));
    let records = vec![("other.local", other), ("tv.local", RecordData::A(PEER))];
    let mut state = NetState::default();
    state.ingest(&mdns(true, records));
    assert_eq!(state.devices()[0].hostname.as_deref(), Some("tv.local"));
}

#[test]
fn address_moves_to_its_newest_holder() {
    let mut state = NetState::default();
    state.ingest(&arp(PEER, PEER_MAC));
    state.ingest(&arp(PEER, ROUTER_MAC));

    let devices = state.devices();
    assert_eq!(devices.len(), 2);
    assert_eq!(devices[0].mac, ROUTER_MAC);
    assert_eq!(devices[0].ips, [IpAddr::V4(PEER)]);
    assert!(devices[1].ips.is_empty());
}

#[test]
fn arp_probe_and_bogus_macs_add_no_address() {
    let mut state = NetState::default();
    state.ingest(&arp(Ipv4Addr::UNSPECIFIED, PEER_MAC));
    state.ingest(&arp(PEER, MacAddr::BROADCAST));
    state.ingest(&arp(PEER, MacAddr([0; 6])));
    assert_eq!(state.devices().len(), 1);
    assert!(state.devices()[0].ips.is_empty());
}

#[test]
fn airplay_on_a_macbook_is_not_a_media_device() {
    let airplay = || RecordData::Ptr("x._airplay._tcp.local".into());
    let mut state = NetState::default();
    state.ingest(&mdns(true, vec![("_airplay._tcp.local", airplay())]));
    assert_eq!(state.devices()[0].kind, DeviceKind::MediaDevice);
    let name = ("Anns-MacBook-Air.local", RecordData::A(PEER));
    state.ingest(&mdns(true, vec![name]));
    assert_eq!(state.devices()[0].kind, DeviceKind::Computer);
}
