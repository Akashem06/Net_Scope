/************************************************************************************************
 * @file   tls.rs
 *
 * @brief  TLS ClientHello SNI extraction with per-flow reassembly
 *
 * @date   2026-12-17
 * @author Aryan Kashem
 ************************************************************************************************/

//! The ClientHello is the one TLS handshake message sent before encryption starts, and its
//! server_name extension (SNI, RFC 6066) names the site in plain text. Browsers now send a
//! post-quantum key share (X25519MLKEM768, about 1.2KB), which pushes the ClientHello past one
//! TCP segment, so [`TlsReassembler`] buffers the first record of a flow until it is complete.

use std::collections::HashMap;

use chrono::{DateTime, TimeDelta, Utc};

use super::reader::Reader;
use crate::model::Endpoint;

/// TLS record content type for handshake messages
const CONTENT_HANDSHAKE: u8 = 0x16;
/// Handshake message type for ClientHello
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// Extension type for server_name
const EXT_SERVER_NAME: u16 = 0x0000;
/// server_name entry type for a DNS hostname
const NAME_TYPE_HOST: u8 = 0;
/// Size of the TLS record header, type(1) version(2) length(2)
const RECORD_HEADER_LEN: usize = 5;
/// Max TLS record payload (RFC 8446 section 5.1, 2^14)
const MAX_RECORD_LEN: usize = 16 * 1024;
/// Max flows buffering a partial ClientHello at once
const MAX_PENDING: usize = 256;
/// How long a partial ClientHello waits for its next segment
const PENDING_TTL: TimeDelta = TimeDelta::seconds(10);

/// Direction-specific TCP flow, source then destination
pub type FlowKey = (Endpoint, Endpoint);

/// A ClientHello record still waiting for segments
struct Pending {
    /// Bytes collected so far, starting at the record header
    buf: Vec<u8>,
    /// Full record size, header included
    need: usize,
    /// Sequence number of the next in-order byte
    next_seq: u32,
    /// Timestamp of the first segment, for expiry
    started: DateTime<Utc>,
}

/// Collects ClientHello records that span several TCP segments
#[derive(Default)]
pub struct TlsReassembler {
    /// Partial records by flow
    pending: HashMap<FlowKey, Pending>,
}

impl TlsReassembler {
    /// Feed one TCP segment payload and return the SNI once a ClientHello completes
    ///
    /// Segments must arrive in order. A retransmitted segment is ignored, and a gap drops
    /// the partial record, since filling holes would need full TCP reassembly.
    pub fn push(
        &mut self,
        ts: DateTime<Utc>,
        key: FlowKey,
        seq: u32,
        payload: &[u8],
    ) -> Option<String> {
        if payload.is_empty() {
            return None;
        }
        if self.pending.contains_key(&key) {
            return self.continue_flow(key, seq, payload);
        }

        let need = client_hello_record_len(payload)?;
        if payload.len() >= need {
            return server_name(&payload[..need]);
        }

        // First segment of a split ClientHello, buffer it
        self.pending.retain(|_, p| ts - p.started < PENDING_TTL);
        if self.pending.len() >= MAX_PENDING {
            return None;
        }
        self.pending.insert(
            key,
            Pending {
                buf: payload.to_vec(),
                need,
                next_seq: seq.wrapping_add(payload.len() as u32),
                started: ts,
            },
        );
        None
    }

    /// Number of flows buffering a partial ClientHello
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Append a segment to a buffered flow
    fn continue_flow(&mut self, key: FlowKey, seq: u32, payload: &[u8]) -> Option<String> {
        let p = self.pending.get_mut(&key)?;
        if seq != p.next_seq {
            // Positive distance back means a retransmit of bytes we already have
            let behind = p.next_seq.wrapping_sub(seq) as i32 > 0;
            if !behind {
                self.pending.remove(&key);
            }
            return None;
        }

        let take = payload.len().min(p.need - p.buf.len());
        p.buf.extend_from_slice(&payload[..take]);
        p.next_seq = seq.wrapping_add(payload.len() as u32);
        if p.buf.len() < p.need {
            return None;
        }
        let done = self.pending.remove(&key)?;
        server_name(&done.buf)
    }
}

/// Full record length if `payload` starts a TLS record carrying a ClientHello
fn client_hello_record_len(payload: &[u8]) -> Option<usize> {
    let mut r = Reader::new(payload);
    let content = r.u8()?;
    let major = r.u8()?;
    r.skip(1)?;
    let len = r.u16()? as usize;
    let handshake = r.u8()?;
    let is_hello =
        content == CONTENT_HANDSHAKE && major == 3 && handshake == HANDSHAKE_CLIENT_HELLO;
    (is_hello && len <= MAX_RECORD_LEN).then_some(RECORD_HEADER_LEN + len)
}

/// Extract the SNI hostname from one complete TLS record holding a ClientHello
///
/// Record(type, version, len) > handshake(type, len24) > hello body. The body is
/// version(2) random(32) session_id(len8) cipher_suites(len16) compression(len8)
/// extensions(len16), and the extension list is type(2) len(2) data entries.
pub fn server_name(record: &[u8]) -> Option<String> {
    let mut r = Reader::new(record);
    if r.u8()? != CONTENT_HANDSHAKE {
        return None;
    }
    r.skip(2)?;
    let len = r.u16()? as usize;
    let mut frag = r.sub(len)?;

    if frag.u8()? != HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let hs_len = frag.u24()? as usize;
    let mut hello = frag.sub(hs_len)?;

    // Skip to the extension list
    hello.skip(2 + 32)?;
    let sid_len = hello.u8()? as usize;
    hello.skip(sid_len)?;
    let suites_len = hello.u16()? as usize;
    hello.skip(suites_len)?;
    let comp_len = hello.u8()? as usize;
    hello.skip(comp_len)?;
    let ext_len = hello.u16()? as usize;
    let mut exts = hello.sub(ext_len)?;

    while !exts.is_empty() {
        let ext_type = exts.u16()?;
        let len = exts.u16()? as usize;
        let mut data = exts.sub(len)?;
        if ext_type == EXT_SERVER_NAME {
            return host_name(&mut data);
        }
    }
    None
}

/// Read the host_name entry from server_name extension data, list_len(2) then type(1) len(2) name
fn host_name(data: &mut Reader) -> Option<String> {
    let list_len = data.u16()? as usize;
    let mut list = data.sub(list_len)?;
    while !list.is_empty() {
        let name_type = list.u8()?;
        let len = list.u16()? as usize;
        let name = list.bytes(len)?;
        if name_type == NAME_TYPE_HOST {
            // Hostnames are ASCII (RFC 6066 section 3), anything else is not worth trusting
            let host = std::str::from_utf8(name).ok()?;
            let valid = !host.is_empty() && host.bytes().all(|b| b.is_ascii_graphic());
            return valid.then(|| host.to_ascii_lowercase());
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    /// Wrap `body` in a 16-bit length prefix
    fn len16(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    /// Build a ClientHello record for `host`, padded with a padding extension to `pad` bytes
    pub fn client_hello(host: &str, pad: usize) -> Vec<u8> {
        let mut sni_entry = vec![NAME_TYPE_HOST];
        sni_entry.extend(len16(host.as_bytes()));
        let sni_data = len16(&sni_entry);

        let mut exts = Vec::new();
        // supported_versions first, so SNI is not the first extension
        exts.extend_from_slice(&[0x00, 0x2b]);
        exts.extend(len16(&[2, 0x03, 0x04]));
        exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
        exts.extend(len16(&sni_data));
        exts.extend_from_slice(&[0x00, 0x15]);
        exts.extend(len16(&vec![0; pad]));

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0xab; 32]);
        body.push(32);
        body.extend_from_slice(&[0xcd; 32]);
        body.extend(len16(&[0x13, 0x01, 0x13, 0x02]));
        body.extend_from_slice(&[1, 0]);
        body.extend(len16(&exts));

        let mut hs = vec![HANDSHAKE_CLIENT_HELLO];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(body);

        let mut rec = vec![CONTENT_HANDSHAKE, 0x03, 0x01];
        rec.extend(len16(&hs));
        rec
    }

    /// A flow key from this machine to a server
    fn key() -> FlowKey {
        let me = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 52));
        let srv = IpAddr::V4(Ipv4Addr::new(157, 240, 22, 35));
        (
            Endpoint::new(me, Some(51022)),
            Endpoint::new(srv, Some(443)),
        )
    }

    #[test]
    fn extracts_sni_from_single_segment() {
        let rec = client_hello("Instagram.com", 16);
        assert_eq!(server_name(&rec).as_deref(), Some("instagram.com"));
        let mut tls = TlsReassembler::default();
        assert_eq!(
            tls.push(Utc::now(), key(), 1, &rec).as_deref(),
            Some("instagram.com")
        );
        assert_eq!(tls.pending_len(), 0);
    }

    #[test]
    fn reassembles_split_hello() {
        let rec = client_hello("www.google.com", 1700);
        let (a, b) = rec.split_at(1460);
        let mut tls = TlsReassembler::default();
        let now = Utc::now();
        assert_eq!(tls.push(now, key(), 1000, a), None);
        // Retransmit of the first segment is ignored
        assert_eq!(tls.push(now, key(), 1000, a), None);
        assert_eq!(tls.pending_len(), 1);
        let sni = tls.push(now, key(), 1000 + a.len() as u32, b);
        assert_eq!(sni.as_deref(), Some("www.google.com"));
        assert_eq!(tls.pending_len(), 0);
    }

    #[test]
    fn gap_drops_partial_hello() {
        let rec = client_hello("example.com", 1700);
        let mut tls = TlsReassembler::default();
        let now = Utc::now();
        tls.push(now, key(), 1, &rec[..1000]);
        assert_eq!(tls.push(now, key(), 5000, &rec[1000..]), None);
        assert_eq!(tls.pending_len(), 0);
    }

    #[test]
    fn stale_partials_expire() {
        let rec = client_hello("example.com", 1700);
        let mut tls = TlsReassembler::default();
        let t0 = Utc::now();
        tls.push(t0, key(), 1, &rec[..1000]);
        let mut other = key();
        other.0.port = Some(60000);
        tls.push(t0 + TimeDelta::seconds(11), other, 1, &rec[..1000]);
        assert_eq!(tls.pending_len(), 1);
    }

    #[test]
    fn ignores_non_hello_payloads() {
        let mut tls = TlsReassembler::default();
        assert_eq!(tls.push(Utc::now(), key(), 1, b"GET / HTTP/1.1\r\n"), None);
        // Application data record (0x17)
        assert_eq!(
            tls.push(Utc::now(), key(), 1, &[0x17, 3, 3, 0, 5, 1, 2, 3, 4, 5]),
            None
        );
        assert_eq!(tls.pending_len(), 0);
    }

    #[test]
    fn truncated_hello_has_no_sni() {
        let rec = client_hello("example.com", 0);
        for cut in 0..rec.len() {
            assert_eq!(server_name(&rec[..cut]), None);
        }
    }
}
