/************************************************************************************************
 * @file   names.rs
 *
 * @brief  IP to hostname cache, learned from DNS answers
 *
 * @date   2026-12-19
 * @author Aryan Kashem
 ************************************************************************************************/

//! Passive DNS. Each answer we overhear says which name an address was looked up as, which
//! labels later connections to that address. It is a hint, not proof. Many sites share one CDN
//! address and the newest lookup wins, so SNI takes priority wherever a flow has it.

use std::collections::HashMap;
use std::net::IpAddr;

use chrono::{DateTime, Utc};

use super::evict_oldest;
use crate::model::{DnsMessage, RecordData};

/// Max addresses remembered
const MAX_NAMES: usize = 8192;

/// A name learned for one address
struct Entry {
    /// Hostname that was looked up
    name: String,
    /// Timestamp of the latest answer, for eviction
    seen: DateTime<Utc>,
}

/// Hostnames by resolved address
#[derive(Default)]
pub struct NameCache {
    /// Latest name for each address
    entries: HashMap<IpAddr, Entry>,
}

impl NameCache {
    /// Learn addresses from a DNS response, ignores queries
    ///
    /// Addresses map to the name in the question, not the record owner. Behind a CNAME chain
    /// the owner is a CDN host, while the question is the site that was actually asked for.
    /// TTLs are ignored, since connections routinely outlive them.
    pub fn learn(&mut self, ts: DateTime<Utc>, msg: &DnsMessage) {
        let (true, Some(name)) = (msg.is_response, msg.questions.first()) else {
            return;
        };
        for record in &msg.records {
            let ip = match record.data {
                RecordData::A(ip) => IpAddr::V4(ip),
                RecordData::Aaaa(ip) => IpAddr::V6(ip),
                _ => continue,
            };
            if !self.entries.contains_key(&ip) {
                evict_oldest(&mut self.entries, MAX_NAMES, |e| e.seen);
            }
            let name = name.clone();
            self.entries.insert(ip, Entry { name, seen: ts });
        }
    }

    /// Latest name an address was looked up as
    pub fn get(&self, ip: IpAddr) -> Option<&str> {
        self.entries.get(&ip).map(|e| e.name.as_str())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::model::DnsRecord;

    /// A message asking for `question`, answered with `ip` under a CDN owner name
    fn message(is_response: bool, question: &str, ip: Ipv4Addr) -> DnsMessage {
        DnsMessage {
            is_response,
            questions: vec![question.into()],
            records: vec![DnsRecord {
                name: "edge.cdn.net".into(),
                ttl: 60,
                data: RecordData::A(ip),
            }],
        }
    }

    #[test]
    fn maps_to_question_and_newest_wins() {
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let mut names = NameCache::default();
        names.learn(Utc::now(), &message(false, "query.com", ip));
        assert_eq!(names.get(ip.into()), None);
        names.learn(Utc::now(), &message(true, "a.com", ip));
        assert_eq!(names.get(ip.into()), Some("a.com"));
        names.learn(Utc::now(), &message(true, "b.com", ip));
        assert_eq!(names.get(ip.into()), Some("b.com"));
    }

    #[test]
    fn stays_within_cap() {
        let mut names = NameCache::default();
        for i in 0..MAX_NAMES as u32 + 10 {
            names.learn(Utc::now(), &message(true, "a.com", Ipv4Addr::from(i)));
        }
        assert_eq!(names.entries.len(), MAX_NAMES);
    }
}
