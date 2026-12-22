/************************************************************************************************
 * @file   lib.rs
 *
 * @brief  Crate root for the net_scope capture engine
 *
 * @date   2026-12-16
 * @author Aryan Kashem
 ************************************************************************************************/

//! net_scope core, the passive capture engine and the data model its clients render.
//!
//! Capture is read-only. net_scope never injects packets, never spoofs ARP or DNS, and never
//! probes other hosts. It sees this machine's own traffic plus the broadcast and multicast
//! announcements every device makes. See CLAUDE.md for the boundary it keeps and why.

pub mod history;
pub mod model;
pub mod parse;
pub mod recorder;
pub mod source;
pub mod state;

pub use history::{History, HistoryError};
pub use model::{
    ArpInfo, ArpOp, CapturedPacket, Device, DeviceKind, DhcpInfo, DhcpMsgType, Direction,
    DnsMessage, DnsRecord, Endpoint, Flow, MacAddr, NameSource, Observation, Protocol, RecordData,
    SsdpInfo,
};
pub use parse::{LocalAddr, LocalNet, Parser};
pub use recorder::{RecordError, Recorder, Report, Step};
#[cfg(feature = "pcap-backend")]
pub use source::{list_interfaces, InterfaceInfo, PcapSource};
pub use source::{CaptureError, CaptureResult, MockSource, PacketSource};
pub use state::{Gateway, NetState, Traffic};
