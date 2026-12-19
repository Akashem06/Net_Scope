/************************************************************************************************
 * @file   link.rs
 *
 * @brief  Link layer helpers, ARP and MAC addresses
 *
 * @date   2026-12-17
 * @author Aryan Kashem
 ************************************************************************************************/

//! ARP (RFC 826) maps an IPv4 address to a MAC. Requests go to broadcast, so every host on the
//! segment hears them. That makes ARP the backbone of a passive device census.

use std::net::Ipv4Addr;

use etherparse::{ArpHardwareId, ArpOperation, ArpPacketSlice, EtherType};

use crate::model::{ArpInfo, ArpOp, MacAddr};

/// Decode an Ethernet / IPv4 ARP packet, `None` for other hardware or protocol types
pub fn arp(slice: &ArpPacketSlice) -> Option<ArpInfo> {
    if slice.hw_addr_type() != ArpHardwareId::ETHERNET || slice.proto_addr_type() != EtherType::IPV4
    {
        return None;
    }
    Some(ArpInfo {
        op: arp_op(slice.operation()),
        sender_mac: mac(slice.sender_hw_addr())?,
        sender_ip: ipv4(slice.sender_protocol_addr())?,
        target_mac: mac(slice.target_hw_addr())?,
        target_ip: ipv4(slice.target_protocol_addr())?,
    })
}

/// Map an etherparse ARP operation to ours
fn arp_op(op: ArpOperation) -> ArpOp {
    match op {
        ArpOperation::REQUEST => ArpOp::Request,
        ArpOperation::REPLY => ArpOp::Reply,
        other => ArpOp::Other(other.0),
    }
}

/// A MAC from a 6-byte slice
pub fn mac(bytes: &[u8]) -> Option<MacAddr> {
    bytes.try_into().ok().map(MacAddr)
}

/// An IPv4 address from a 4-byte slice
fn ipv4(bytes: &[u8]) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(bytes).ok().map(Ipv4Addr::from)
}
