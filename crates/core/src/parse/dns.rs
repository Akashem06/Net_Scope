/************************************************************************************************
 * @file   dns.rs
 *
 * @brief  DNS and mDNS message parser
 *
 * @date   2026-12-17
 * @author Aryan Kashem
 ************************************************************************************************/

//! Reads the header, questions, and answer and additional records of a DNS message (RFC 1035).
//! mDNS (RFC 6762) uses the same wire format, so one parser serves both.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::reader::Reader;
use crate::model::{DnsMessage, DnsRecord, RecordData};

/// Max encoded name length (RFC 1035 section 2.3.4)
const MAX_NAME_LEN: usize = 255;
/// Max compression pointers followed in one name
const MAX_JUMPS: usize = 32;
/// Max questions kept from one message
const MAX_QUESTIONS: usize = 32;
/// Max records kept from one message
const MAX_RECORDS: usize = 64;

/// Size of the fixed DNS header in bytes
const HEADER_LEN: usize = 12;
/// QR bit in the flags word, set on responses
const FLAG_QR: u16 = 0x8000;

/// Record type for an IPv4 address
const TYPE_A: u16 = 1;
/// Record type for a canonical name
const TYPE_CNAME: u16 = 5;
/// Record type for a pointer
const TYPE_PTR: u16 = 12;
/// Record type for text strings
const TYPE_TXT: u16 = 16;
/// Record type for an IPv6 address
const TYPE_AAAA: u16 = 28;
/// Record type for a service location
const TYPE_SRV: u16 = 33;

/// Parse a DNS or mDNS payload
///
/// Returns `None` if the header itself is truncated. A message that breaks partway through
/// keeps the questions and records read before the break.
pub fn parse(payload: &[u8]) -> Option<DnsMessage> {
    let mut r = Reader::new(payload);
    if r.remaining() < HEADER_LEN {
        return None;
    }

    // Header, id(2) flags(2) qdcount(2) ancount(2) nscount(2) arcount(2)
    r.skip(2)?;
    let flags = r.u16()?;
    let qd = r.u16()? as usize;
    let an = r.u16()? as usize;
    let ns = r.u16()? as usize;
    let ar = r.u16()? as usize;

    let mut msg = DnsMessage {
        is_response: flags & FLAG_QR != 0,
        questions: Vec::new(),
        records: Vec::new(),
    };

    for _ in 0..qd {
        let Some(name) = read_question(&mut r) else {
            return Some(msg);
        };
        if msg.questions.len() < MAX_QUESTIONS {
            msg.questions.push(name);
        }
    }

    // Answer, authority and additional records share one format. Authority is skipped
    for i in 0..an + ns + ar {
        let Some(record) = read_record(&mut r) else {
            return Some(msg);
        };
        let in_authority = i >= an && i < an + ns;
        if !in_authority && msg.records.len() < MAX_RECORDS {
            msg.records.push(record);
        }
    }
    Some(msg)
}

/// Read one question, name(var) type(2) class(2), and return its name
fn read_question(r: &mut Reader) -> Option<String> {
    let name = read_name(r)?;
    r.skip(4)?;
    Some(name)
}

/// Read one resource record, name(var) type(2) class(2) ttl(4) rdlength(2) rdata(var)
fn read_record(r: &mut Reader) -> Option<DnsRecord> {
    let name = read_name(r)?;
    let rtype = r.u16()?;
    r.skip(2)?;
    let ttl = r.u32()?;
    let rdlen = r.u16()? as usize;

    // Names inside rdata may point anywhere in the message, so decode from the full buffer
    let rdata_start = r.pos();
    let mut rdata = r.sub(rdlen)?;
    let mut at_rdata = r.clone();
    at_rdata.seek(rdata_start)?;

    let data = match rtype {
        TYPE_A => RecordData::A(Ipv4Addr::from(rdata.array::<4>()?)),
        TYPE_AAAA => RecordData::Aaaa(Ipv6Addr::from(rdata.array::<16>()?)),
        TYPE_CNAME => RecordData::Cname(read_name(&mut at_rdata)?),
        TYPE_PTR => RecordData::Ptr(read_name(&mut at_rdata)?),
        TYPE_SRV => {
            // priority(2) weight(2) port(2) target(var)
            at_rdata.skip(4)?;
            let port = at_rdata.u16()?;
            RecordData::Srv {
                target: read_name(&mut at_rdata)?,
                port,
            }
        }
        TYPE_TXT => RecordData::Txt(read_txt(&mut rdata)?),
        other => RecordData::Other(other),
    };
    Some(DnsRecord { name, ttl, data })
}

/// Read TXT rdata, a run of length-prefixed strings
fn read_txt(r: &mut Reader) -> Option<Vec<String>> {
    let mut out = Vec::new();
    while !r.is_empty() {
        let len = r.u8()? as usize;
        out.push(String::from_utf8_lossy(r.bytes(len)?).into_owned());
    }
    Some(out)
}

/// Read a possibly compressed domain name and leave `r` just past it
///
/// A name is a run of labels, each a length byte then that many bytes, ended by a zero byte.
/// To save space a name can instead end in a 2-byte pointer (top bits `11`, low 14 bits an
/// offset) to a suffix stored earlier in the message.
///
/// Pointers come from the sender, so they are untrusted. Every jump must land strictly before
/// the start of the segment we jumped from. Two pointers can otherwise bounce between each
/// other forever, even if each one points backwards from its own position.
fn read_name(r: &mut Reader) -> Option<String> {
    let mut labels: Vec<String> = Vec::new();
    let mut encoded_len = 0usize;
    let mut jumps = 0usize;
    let mut segment_start = r.pos();
    // Where the caller's reader resumes, set at the first jump
    let mut resume: Option<usize> = None;
    let mut cur = r.clone();

    loop {
        let len = cur.u8()?;
        match len & 0xc0 {
            // Plain label, or the root label ending the name
            0x00 => {
                if len == 0 {
                    break;
                }
                encoded_len += len as usize + 1;
                if encoded_len > MAX_NAME_LEN {
                    return None;
                }
                let label = cur.bytes(len as usize)?;
                labels.push(String::from_utf8_lossy(label).into_owned());
            }
            // Compression pointer, 14-bit offset into the message
            0xc0 => {
                let offset = (((len & 0x3f) as usize) << 8) | cur.u8()? as usize;
                jumps += 1;
                if offset >= segment_start || jumps > MAX_JUMPS {
                    return None;
                }
                resume.get_or_insert(cur.pos());
                cur.seek(offset)?;
                segment_start = offset;
            }
            // 0x40 and 0x80 are reserved label types
            _ => return None,
        }
    }

    r.seek(resume.unwrap_or(cur.pos()))?;
    if labels.is_empty() {
        return Some(".".to_string());
    }
    Some(labels.join("."))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Encode a dotted name as uncompressed labels
    pub fn name(n: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in n.split('.').filter(|l| !l.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// Build a header with the given flags and section counts
    pub fn header(flags: u16, qd: u16, an: u16, ns: u16, ar: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34];
        for v in [flags, qd, an, ns, ar] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out
    }

    /// Append a record with an already-encoded owner name
    pub fn record(out: &mut Vec<u8>, owner: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) {
        out.extend_from_slice(owner);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }

    /// A response for `instagram.com`, with a CNAME and an A record using compression
    pub fn instagram_response() -> Vec<u8> {
        let mut m = header(0x8180, 1, 2, 0, 0);
        let qname_at = m.len() as u8;
        m.extend(name("instagram.com"));
        m.extend_from_slice(&[0, 1, 0, 1]);
        let ptr = [0xc0, qname_at];
        // CNAME target "z-p42.instagram.com" as label + pointer to the question name
        let mut target = vec![5];
        target.extend_from_slice(b"z-p42");
        target.extend_from_slice(&ptr);
        let cname_at = m.len() + 12;
        record(&mut m, &ptr, TYPE_CNAME, 300, &target);
        record(
            &mut m,
            &[0xc0, cname_at as u8],
            TYPE_A,
            60,
            &[157, 240, 22, 35],
        );
        m
    }

    #[test]
    fn parses_compressed_response() {
        let msg = parse(&instagram_response()).unwrap();
        assert!(msg.is_response);
        assert_eq!(msg.questions, vec!["instagram.com"]);
        assert_eq!(
            msg.records,
            vec![
                DnsRecord {
                    name: "instagram.com".into(),
                    ttl: 300,
                    data: RecordData::Cname("z-p42.instagram.com".into()),
                },
                DnsRecord {
                    name: "z-p42.instagram.com".into(),
                    ttl: 60,
                    data: RecordData::A(Ipv4Addr::new(157, 240, 22, 35)),
                },
            ]
        );
    }

    #[test]
    fn parses_mdns_service_records() {
        let mut m = header(0x8400, 0, 3, 0, 1);
        let svc = name("_googlecast._tcp.local");
        let inst = name("Chromecast-8f2._googlecast._tcp.local");
        record(&mut m, &svc, TYPE_PTR, 120, &inst);
        let mut srv = vec![0, 0, 0, 0, 0x1f, 0x49];
        srv.extend(name("8f2.local"));
        record(&mut m, &inst, TYPE_SRV, 120, &srv);
        record(&mut m, &inst, TYPE_TXT, 120, b"\x07md=Room\x05fn=TV");
        record(&mut m, &name("8f2.local"), TYPE_A, 120, &[192, 168, 1, 31]);

        let msg = parse(&m).unwrap();
        let data: Vec<_> = msg.records.iter().map(|r| r.data.clone()).collect();
        assert_eq!(
            data,
            vec![
                RecordData::Ptr("Chromecast-8f2._googlecast._tcp.local".into()),
                RecordData::Srv {
                    target: "8f2.local".into(),
                    port: 8009
                },
                RecordData::Txt(vec!["md=Room".into(), "fn=TV".into()]),
                RecordData::A(Ipv4Addr::new(192, 168, 1, 31)),
            ]
        );
    }

    #[test]
    fn skips_authority_records() {
        let mut m = header(0x8180, 0, 1, 1, 1);
        record(&mut m, &name("a.com"), TYPE_A, 1, &[1, 1, 1, 1]);
        record(&mut m, &name("ns.com"), TYPE_A, 1, &[2, 2, 2, 2]);
        record(&mut m, &name("c.com"), TYPE_A, 1, &[3, 3, 3, 3]);
        let names: Vec<_> = parse(&m)
            .unwrap()
            .records
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(names, vec!["a.com", "c.com"]);
    }

    #[test]
    fn rejects_pointer_loops() {
        // Name at 12 is label "ab" then a pointer back to 12. Backward from the pointer, but a loop
        let mut m = header(0, 1, 0, 0, 0);
        m.extend_from_slice(&[2, b'a', b'b', 0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(parse(&m).unwrap().questions, Vec::<String>::new());

        // Self-pointer
        let mut m = header(0, 1, 0, 0, 0);
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert!(parse(&m).unwrap().questions.is_empty());
    }

    #[test]
    fn rejects_forward_pointers_and_reserved_labels() {
        let mut m = header(0, 1, 0, 0, 0);
        m.extend_from_slice(&[0xc0, 20, 0, 1, 0, 1, 1, b'x', 0]);
        assert!(parse(&m).unwrap().questions.is_empty());

        let mut m = header(0, 1, 0, 0, 0);
        m.extend_from_slice(&[0x40, 0, 1, 0, 1]);
        assert!(parse(&m).unwrap().questions.is_empty());
    }

    #[test]
    fn truncated_messages_keep_what_parsed() {
        assert!(parse(&[0; 11]).is_none());
        let full = instagram_response();
        let msg = parse(&full[..full.len() - 2]).unwrap();
        assert_eq!(msg.questions, vec!["instagram.com"]);
        assert_eq!(msg.records.len(), 1);
    }

    #[test]
    fn rejects_overlong_names() {
        let mut m = header(0, 1, 0, 0, 0);
        for _ in 0..5 {
            m.push(63);
            m.extend_from_slice(&[b'a'; 63]);
        }
        m.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(parse(&m).unwrap().questions.is_empty());
    }
}
