//! net_scope core: the passive capture engine and the data model its clients render.
//!
//! Capture is read-only. net_scope never injects packets, never spoofs ARP or DNS,
//! and never probes other hosts. It sees this machine's own traffic plus the
//! broadcast and multicast announcements every device makes. See CLAUDE.md for the
//! boundary it keeps and why.

pub mod model;
pub mod source;

pub use model::{CapturedPacket, Device, DeviceKind, Direction, Endpoint, Flow, MacAddr, Protocol};
#[cfg(feature = "pcap-backend")]
pub use source::{list_interfaces, InterfaceInfo, PcapSource};
pub use source::{CaptureError, CaptureResult, MockSource, PacketSource};
