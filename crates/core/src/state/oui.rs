/************************************************************************************************
 * @file   oui.rs
 *
 * @brief  MAC address to vendor lookup
 *
 * @date   2026-12-19
 * @author Aryan Kashem
 ************************************************************************************************/

//! The first bits of a MAC are assigned to its manufacturer by the IEEE. Blocks come in three
//! sizes (24, 28 and 36 bits), so lookup tries the longest prefix first. The table is bundled,
//! so no lookup ever leaves this machine. Regenerate it with `tools/gen_oui.py`.

use std::collections::HashMap;
use std::sync::LazyLock;

use crate::model::MacAddr;

/// Bundled table, one `hex prefix <tab> vendor` row per block
const TABLE: &str = include_str!("../../assets/oui.tsv");
/// Prefix lengths in hex digits, longest first (36, 28 and 24 bits)
const PREFIX_DIGITS: [usize; 3] = [9, 7, 6];

/// Vendor by lowercase hex prefix, built on first use
static VENDORS: LazyLock<HashMap<&str, &str>> =
    LazyLock::new(|| TABLE.lines().filter_map(|l| l.split_once('\t')).collect());

/// Look up the vendor of a MAC, `None` if unassigned or locally administered
pub fn vendor(mac: MacAddr) -> Option<&'static str> {
    // Random and virtual MACs were never assigned, a match would be a coincidence
    if mac.is_locally_administered() {
        return None;
    }
    let hex: String = mac.0.iter().map(|b| format!("{b:02x}")).collect();
    PREFIX_DIGITS
        .iter()
        .find_map(|&n| VENDORS.get(&hex[..n]).copied())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_24_bit_vendor() {
        let mac = MacAddr([0xf4, 0xf5, 0xd8, 0x00, 0x8f, 0x02]);
        assert_eq!(vendor(mac), Some("Google, Inc."));
    }

    #[test]
    fn finds_smaller_blocks() {
        for digits in [7, 9] {
            let (prefix, name) = VENDORS.iter().find(|(p, _)| p.len() == digits).unwrap();
            let bits = u64::from_str_radix(&format!("{prefix:0<12}"), 16).unwrap();
            let mac = MacAddr(bits.to_be_bytes()[2..].try_into().unwrap());
            assert_eq!(vendor(mac), Some(*name));
        }
    }

    #[test]
    fn random_macs_have_no_vendor() {
        assert_eq!(vendor(MacAddr([0x02, 0, 0, 0, 0, 1])), None);
    }
}
