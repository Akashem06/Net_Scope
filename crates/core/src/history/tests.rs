/************************************************************************************************
 * @file   tests.rs
 *
 * @brief  History database tests
 *
 * @date   2026-12-19
 * @author Aryan Kashem
 ************************************************************************************************/

//! Runs [`History`] on an in-memory database with hand-built packets

use std::net::Ipv4Addr;

use super::*;
use crate::model::{ArpInfo, ArpOp, CapturedPacket, Direction, Endpoint, Observation, Protocol};

/// This machine
const ME: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 52);
/// Another address on the LAN
const PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 31);
/// A server on the internet
const SERVER: Ipv4Addr = Ipv4Addr::new(104, 20, 23, 154);
/// Home router
const HOME: MacAddr = MacAddr([0x48, 0x96, 0xd9, 0, 0, 1]);
/// Router of another network
const CAFE: MacAddr = MacAddr([0xf8, 0x9e, 0x28, 0, 0, 1]);
/// A LAN device
const TV: MacAddr = MacAddr([0xf4, 0xf5, 0xd8, 0, 0, 1]);
/// Another LAN device
const PHONE: MacAddr = MacAddr([0x3c, 0x28, 0x6d, 0, 0, 1]);

/// An empty in-memory database
fn history() -> History {
    History::from_connection(Connection::open_in_memory().unwrap()).unwrap()
}

/// Now, plus some seconds
fn at(secs: i64) -> DateTime<Utc> {
    Utc::now() + TimeDelta::seconds(secs)
}

/// A 100 byte packet from the internet, relayed by `router`
fn internet(ts: DateTime<Utc>, router: MacAddr) -> CapturedPacket {
    CapturedPacket {
        timestamp: ts,
        src: Endpoint::new(SERVER.into(), Some(443)),
        dst: Endpoint::new(ME.into(), Some(6000)),
        protocol: Protocol::Tcp,
        length: 100,
        direction: Direction::Inbound,
        src_mac: Some(router),
        observation: None,
    }
}

/// An ARP request announcing that `mac` holds `ip`
fn arp(ts: DateTime<Utc>, mac: MacAddr, ip: Ipv4Addr) -> CapturedPacket {
    CapturedPacket {
        timestamp: ts,
        src: Endpoint::new(ip.into(), None),
        dst: Endpoint::new(ME.into(), None),
        protocol: Protocol::Arp,
        length: 42,
        direction: Direction::Broadcast,
        src_mac: Some(mac),
        observation: Some(Observation::Arp(ArpInfo {
            op: ArpOp::Request,
            sender_mac: mac,
            sender_ip: ip,
            target_mac: MacAddr([0; 6]),
            target_ip: ME,
        })),
    }
}

/// State fed with `packets`
fn state(packets: &[CapturedPacket]) -> NetState {
    let mut state = NetState::default();
    packets.iter().for_each(|p| state.ingest(p));
    state
}

/// A database where the home network is known and was trusted `hours` ago
fn trusted_home(hours: i64) -> (History, i64) {
    let mut history = history();
    let saved = history.save(&mut state(&[internet(at(0), HOME)])).unwrap();
    let id = saved.unwrap().network.id;
    let when = Utc::now() - TimeDelta::hours(hours);
    assert!(history.trust(id, Some("Home"), when).unwrap());
    (history, id)
}

#[test]
fn nothing_is_saved_before_the_network_is_known() {
    let mut history = history();
    let mut state = state(&[arp(at(0), TV, PEER)]);
    assert_eq!(history.save(&mut state).unwrap(), None);
    assert!(history.networks().unwrap().is_empty());
}

#[test]
fn untrusted_networks_store_traffic_but_no_devices() {
    let mut history = history();
    let mut state = state(&[arp(at(0), TV, PEER), internet(at(1), CAFE)]);
    let saved = history.save(&mut state).unwrap().unwrap();
    let id = saved.network.id;
    assert!(saved.events.is_empty());
    assert!(history.devices(id).unwrap().is_empty());
    let today = Local::now().date_naive() - TimeDelta::days(1);
    assert_eq!(history.top_hosts(id, today, 10).unwrap()[0].bytes_down, 100);
}

#[test]
fn repeated_saves_do_not_count_traffic_twice() {
    let mut history = history();
    let mut state = state(&[internet(at(0), HOME)]);
    let id = history.save(&mut state).unwrap().unwrap().network.id;
    history.save(&mut state).unwrap();
    state.ingest(&internet(at(1), HOME));
    history.save(&mut state).unwrap();
    let from = Local::now().date_naive() - TimeDelta::days(1);
    assert_eq!(
        history.top_hosts(id, from, 10).unwrap(),
        [HostTotal {
            host: SERVER.to_string(),
            bytes_up: 0,
            bytes_down: 200,
        }]
    );
}

#[test]
fn new_devices_are_reported_once_and_only_after_learning() {
    let packets = [arp(at(0), TV, PEER), internet(at(1), HOME)];

    let (mut learning, id) = trusted_home(1);
    let saved = learning.save(&mut state(&packets)).unwrap().unwrap();
    assert!(saved.events.is_empty());
    assert_eq!(learning.devices(id).unwrap().len(), 1);

    let (mut settled, id) = trusted_home(LEARNING_HOURS + 1);
    let saved = settled.save(&mut state(&packets)).unwrap().unwrap();
    assert_eq!(saved.events.len(), 1);
    assert!(saved.events[0].message.contains("new device f4:f5:d8"));
    // A restart sees the same device again, but it is known now
    let saved = settled.save(&mut state(&packets)).unwrap().unwrap();
    assert!(saved.events.is_empty());
    assert_eq!(settled.events(id, 10).unwrap().len(), 1);
}

#[test]
fn address_changing_holder_is_reported_without_flooding() {
    let (mut history, id) = trusted_home(1);
    let mut messages = 0;
    for i in 0..10 {
        let mac = if i % 2 == 0 { TV } else { PHONE };
        let mut state = state(&[arp(at(i), mac, PEER), internet(at(i), HOME)]);
        messages += history.save(&mut state).unwrap().unwrap().events.len();
    }
    // One per direction, though it flipped nine times
    assert_eq!(messages, 2);
    let events = history.events(id, 10).unwrap();
    assert!(events
        .iter()
        .all(|e| e.message.contains("192.168.1.31 moved")));
    let holders = history.devices(id).unwrap();
    let phone = holders.iter().find(|d| d.mac == PHONE.to_string()).unwrap();
    let tv = holders.iter().find(|d| d.mac == TV.to_string()).unwrap();
    assert_eq!(phone.ip, Some(PEER.to_string()));
    assert_eq!(tv.ip, None);
}

#[test]
fn devices_wait_for_the_router_to_be_heard_again() {
    let (mut history, id) = trusted_home(1);
    let mut state = state(&[internet(at(0), HOME), arp(at(1), TV, PEER)]);
    history.save(&mut state).unwrap();
    assert!(history.devices(id).unwrap().is_empty());
    state.ingest(&internet(at(2), HOME));
    history.save(&mut state).unwrap();
    assert_eq!(history.devices(id).unwrap().len(), 1);
}

#[test]
fn moving_to_another_network_is_detected() {
    let mut state = state(&[internet(at(0), HOME)]);
    // Two routers on one network alternate, which is not a move
    for i in 0..100 {
        state.ingest(&internet(at(i), if i % 2 == 0 { HOME } else { CAFE }));
    }
    assert!(!state.network_changed());
    state.ingest(&arp(at(200), TV, PEER));
    for i in 0..30 {
        state.ingest(&internet(at(201 + i), CAFE));
    }
    assert!(state.network_changed());

    // The cafe's device must not land in the home history
    let (mut history, id) = trusted_home(1);
    history.save(&mut state).unwrap();
    assert!(history.devices(id).unwrap().is_empty());
}

#[test]
fn forget_removes_everything() {
    let (mut history, id) = trusted_home(1);
    let mut state = state(&[arp(at(0), TV, PEER), internet(at(1), HOME)]);
    history.save(&mut state).unwrap();
    assert!(history.forget(id).unwrap());
    assert!(!history.forget(id).unwrap());
    for table in ["networks", "devices", "addresses", "traffic", "events"] {
        let sql = format!("SELECT count(*) FROM {table}");
        let rows: i64 = history.conn.query_row(&sql, [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 0, "{table}");
    }
}

#[test]
fn old_entries_expire_but_trusted_networks_stay() {
    let (mut history, id) = trusted_home(1);
    let packets = [arp(at(0), TV, PEER), internet(at(1), HOME)];
    history.save(&mut state(&packets)).unwrap();
    history.save(&mut state(&[internet(at(2), CAFE)])).unwrap();

    history
        .purge(at(0) + TimeDelta::days(KEEP_DAYS - 2))
        .unwrap();
    assert_eq!(history.networks().unwrap().len(), 2);
    assert_eq!(history.devices(id).unwrap().len(), 1);

    history
        .purge(at(0) + TimeDelta::days(KEEP_DAYS + 2))
        .unwrap();
    let networks = history.networks().unwrap();
    assert_eq!(networks.len(), 1);
    assert_eq!(networks[0].name.as_deref(), Some("Home"));
    assert!(history.devices(id).unwrap().is_empty());
    let long_ago = Local::now().date_naive() - TimeDelta::days(90);
    assert!(history.top_hosts(id, long_ago, 10).unwrap().is_empty());
}

#[test]
fn newer_schema_is_refused() {
    let conn = Connection::open_in_memory().unwrap();
    conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
        .unwrap();
    assert!(matches!(
        History::from_connection(conn),
        Err(HistoryError::TooNew(_))
    ));
}
