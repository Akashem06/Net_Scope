/************************************************************************************************
 * @file   ssdp.rs
 *
 * @brief  SSDP (UPnP discovery) message parser
 *
 * @date   2026-12-17
 * @author Aryan Kashem
 ************************************************************************************************/

//! SSDP is HTTP-style text over UDP 1900. Devices multicast `NOTIFY` to announce themselves,
//! control points multicast `M-SEARCH`, and devices answer a search with `HTTP/1.1 200 OK`.

use crate::model::SsdpInfo;

/// Max header lines read from one message
const MAX_LINES: usize = 32;

/// Parse an SSDP payload, `None` if the start line is not an SSDP verb
pub fn parse(payload: &[u8]) -> Option<SsdpInfo> {
    let text = String::from_utf8_lossy(payload);
    let mut lines = text.lines();

    let method = match lines.next()?.split_whitespace().next()? {
        "NOTIFY" => "NOTIFY",
        "M-SEARCH" => "M-SEARCH",
        v if v.starts_with("HTTP/") => "HTTP",
        _ => return None,
    };

    let mut info = SsdpInfo {
        method: method.to_string(),
        server: None,
        target: None,
        usn: None,
        location: None,
    };

    // Header names are case-insensitive, and NT / ST carry the same meaning per message kind
    for line in lines.take(MAX_LINES) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = Some(value.trim().to_string());
        match key.trim().to_ascii_uppercase().as_str() {
            "SERVER" => info.server = value,
            "NT" | "ST" => info.target = value,
            "USN" => info.usn = value,
            "LOCATION" => info.location = value,
            _ => {}
        }
    }
    Some(info)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A router announcing its internet gateway service
    pub const ROUTER_NOTIFY: &[u8] = b"NOTIFY * HTTP/1.1\r\n\
        HOST: 239.255.255.250:1900\r\n\
        CACHE-CONTROL: max-age=1800\r\n\
        Location: http://192.168.1.1:5000/rootDesc.xml\r\n\
        server: Linux/5.4 UPnP/1.1 MiniUPnPd/2.2\r\n\
        NT: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
        NTS: ssdp:alive\r\n\
        USN: uuid:1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";

    #[test]
    fn parses_notify_headers() {
        let info = parse(ROUTER_NOTIFY).unwrap();
        assert_eq!(info.method, "NOTIFY");
        assert_eq!(
            info.server.as_deref(),
            Some("Linux/5.4 UPnP/1.1 MiniUPnPd/2.2")
        );
        assert_eq!(
            info.target.as_deref(),
            Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1")
        );
        assert_eq!(
            info.location.as_deref(),
            Some("http://192.168.1.1:5000/rootDesc.xml")
        );
        assert!(info.usn.unwrap().starts_with("uuid:1234"));
    }

    #[test]
    fn parses_search_and_response() {
        let search = b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\nMAN: \"ssdp:discover\"\r\n\r\n";
        let info = parse(search).unwrap();
        assert_eq!(
            (info.method.as_str(), info.target.as_deref()),
            ("M-SEARCH", Some("ssdp:all"))
        );

        let reply = b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nSERVER: Roku/12.0 UPnP/1.0\r\n\r\n";
        assert_eq!(parse(reply).unwrap().method, "HTTP");
    }

    #[test]
    fn rejects_other_payloads() {
        assert!(parse(b"").is_none());
        assert!(parse(b"GET / HTTP/1.1\r\n").is_none());
        assert!(parse(&[0xff, 0x00, 0x13]).is_none());
    }
}
