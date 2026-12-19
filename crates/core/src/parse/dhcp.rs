/************************************************************************************************
 * @file   dhcp.rs
 *
 * @brief  DHCPv4 message parser
 *
 * @date   2026-12-17
 * @author Aryan Kashem
 ************************************************************************************************/

//! Reads the identity fields of a DHCP message (RFC 2131), the fixed BOOTP header followed by
//! a magic cookie and a list of type-length-value options (RFC 2132).

use std::net::Ipv4Addr;

use super::reader::Reader;
use crate::model::{DhcpInfo, DhcpMsgType, MacAddr};

/// Magic cookie marking the start of DHCP options
const MAGIC_COOKIE: u32 = 0x6382_5363;
/// Hardware type for Ethernet in the htype field
const HTYPE_ETHERNET: u8 = 1;

/// Option code for padding, a lone byte with no length
const OPT_PAD: u8 = 0;
/// Option code for the client hostname
const OPT_HOSTNAME: u8 = 12;
/// Option code for the requested IP address
const OPT_REQUESTED_IP: u8 = 50;
/// Option code for the DHCP message type
const OPT_MSG_TYPE: u8 = 53;
/// Option code for the vendor class identifier
const OPT_VENDOR_CLASS: u8 = 60;
/// Option code ending the option list
const OPT_END: u8 = 255;

/// Parse a DHCP payload, `None` if the header or magic cookie is missing
pub fn parse(payload: &[u8]) -> Option<DhcpInfo> {
    let mut r = Reader::new(payload);

    // BOOTP header, op htype hlen hops(1 each) xid(4) secs flags(2 each) ciaddr yiaddr siaddr giaddr(4 each)
    r.skip(1)?;
    let htype = r.u8()?;
    let hlen = r.u8()?;
    r.skip(1 + 4 + 2 + 2 + 4 * 4)?;
    let chaddr = r.array::<16>()?;
    // sname(64) and file(128), legacy BOOTP fields
    r.skip(64 + 128)?;
    if r.u32()? != MAGIC_COOKIE {
        return None;
    }

    let mut info = DhcpInfo {
        msg_type: None,
        client_mac: (htype == HTYPE_ETHERNET && hlen == 6).then(|| {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&chaddr[..6]);
            MacAddr(mac)
        }),
        hostname: None,
        vendor_class: None,
        requested_ip: None,
    };

    // Options until END or the end of the payload. A truncated option ends the walk
    while let Some(code) = r.u8() {
        match code {
            OPT_PAD => continue,
            OPT_END => break,
            _ => {}
        }
        let Some(len) = r.u8() else { break };
        let Some(value) = r.bytes(len as usize) else {
            break;
        };
        match code {
            OPT_MSG_TYPE => info.msg_type = value.first().map(|&t| msg_type(t)),
            OPT_HOSTNAME => info.hostname = Some(text(value)),
            OPT_VENDOR_CLASS => info.vendor_class = Some(text(value)),
            OPT_REQUESTED_IP => {
                info.requested_ip = <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from)
            }
            _ => {}
        }
    }
    Some(info)
}

/// Map an option 53 value to its message type
fn msg_type(t: u8) -> DhcpMsgType {
    match t {
        1 => DhcpMsgType::Discover,
        2 => DhcpMsgType::Offer,
        3 => DhcpMsgType::Request,
        4 => DhcpMsgType::Decline,
        5 => DhcpMsgType::Ack,
        6 => DhcpMsgType::Nak,
        7 => DhcpMsgType::Release,
        8 => DhcpMsgType::Inform,
        other => DhcpMsgType::Other(other),
    }
}

/// Decode an option string, dropping the trailing NULs some clients send
fn text(value: &[u8]) -> String {
    String::from_utf8_lossy(value)
        .trim_end_matches('\0')
        .to_string()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build a DHCP message from a client MAC and raw option bytes (without the END option)
    pub fn message(mac: [u8; 6], options: &[u8]) -> Vec<u8> {
        let mut m = vec![1, HTYPE_ETHERNET, 6, 0];
        m.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        m.extend_from_slice(&[0; 2 + 2 + 16]);
        m.extend_from_slice(&mac);
        m.extend_from_slice(&[0; 10 + 64 + 128]);
        m.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        m.extend_from_slice(options);
        m.push(OPT_END);
        m
    }

    /// A DHCPREQUEST from an Android phone
    pub fn android_request() -> Vec<u8> {
        let mut opts = vec![OPT_MSG_TYPE, 1, 3, OPT_PAD];
        opts.extend_from_slice(&[OPT_REQUESTED_IP, 4, 192, 168, 1, 77]);
        opts.extend_from_slice(&[OPT_HOSTNAME, 8]);
        opts.extend_from_slice(b"Pixel-8\0");
        opts.extend_from_slice(&[OPT_VENDOR_CLASS, 15]);
        opts.extend_from_slice(b"android-dhcp-14");
        message([0x3c, 0x28, 0x6d, 0x01, 0x02, 0x03], &opts)
    }

    #[test]
    fn parses_identity_options() {
        let info = parse(&android_request()).unwrap();
        assert_eq!(
            info,
            DhcpInfo {
                msg_type: Some(DhcpMsgType::Request),
                client_mac: Some(MacAddr([0x3c, 0x28, 0x6d, 0x01, 0x02, 0x03])),
                hostname: Some("Pixel-8".into()),
                vendor_class: Some("android-dhcp-14".into()),
                requested_ip: Some(Ipv4Addr::new(192, 168, 1, 77)),
            }
        );
    }

    #[test]
    fn rejects_missing_cookie() {
        let mut m = android_request();
        m[236] = 0;
        assert!(parse(&m).is_none());
        assert!(parse(&m[..200]).is_none());
    }

    #[test]
    fn truncated_option_keeps_earlier_fields() {
        let m = android_request();
        // Cut inside the vendor class value
        let info = parse(&m[..m.len() - 5]).unwrap();
        assert_eq!(info.hostname.as_deref(), Some("Pixel-8"));
        assert_eq!(info.vendor_class, None);
    }
}
