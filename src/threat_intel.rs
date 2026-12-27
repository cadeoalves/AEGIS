//! Threat Intelligence feed manager (deduplication, expiration, nftables sets, rollback).
#![forbid(unsafe_code)]

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ThreatFeed {
    pub id: String,
    pub name: String,
    pub url: String,
    pub feed_type: String, // "ip" | "domain" | "url"
    pub enabled: bool,
    pub last_updated: Option<u64>,
    pub ttl_secs: u64,
    pub indicator_count: usize,
}

impl ThreatFeed {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("name", Value::String(self.name.clone())),
            ("url", Value::String(self.url.clone())),
            ("feed_type", Value::String(self.feed_type.clone())),
            ("enabled", Value::Bool(self.enabled)),
            ("last_updated", self.last_updated.map(|t| Value::Number(t as f64)).unwrap_or(Value::Null)),
            ("ttl_secs", Value::Number(self.ttl_secs as f64)),
            ("indicator_count", Value::Number(self.indicator_count as f64)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct ThreatIntelState {
    pub feeds: Vec<ThreatFeed>,
    pub blocked_ips: BTreeSet<String>,
    pub blocked_domains: BTreeSet<String>,
}

impl Default for ThreatIntelState {
    fn default() -> Self {
        Self {
            feeds: vec![
                ThreatFeed { id: "urlhaus".into(), name: "abuse.ch URLhaus".into(), url: "https://urlhaus.abuse.ch/downloads/text/".into(), feed_type: "url".into(), enabled: false, last_updated: None, ttl_secs: 3600, indicator_count: 0 },
                ThreatFeed { id: "feodo".into(), name: "abuse.ch Feodo Tracker".into(), url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt".into(), feed_type: "ip".into(), enabled: false, last_updated: None, ttl_secs: 3600, indicator_count: 0 },
                ThreatFeed { id: "threatfox".into(), name: "abuse.ch ThreatFox".into(), url: "https://threatfox.abuse.ch/export/csv/recent/".into(), feed_type: "ip".into(), enabled: false, last_updated: None, ttl_secs: 3600, indicator_count: 0 },
                ThreatFeed { id: "spamhaus_drop".into(), name: "Spamhaus DROP".into(), url: "https://www.spamhaus.org/drop/drop.txt".into(), feed_type: "ip".into(), enabled: false, last_updated: None, ttl_secs: 86400, indicator_count: 0 },
                ThreatFeed { id: "et_compromised".into(), name: "Emerging Threats Compromised".into(), url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt".into(), feed_type: "ip".into(), enabled: false, last_updated: None, ttl_secs: 21600, indicator_count: 0 },
                ThreatFeed { id: "abuseipdb".into(), name: "AbuseIPDB (requires API key)".into(), url: "https://api.abuseipdb.com/api/v2/blacklist".into(), feed_type: "ip".into(), enabled: false, last_updated: None, ttl_secs: 21600, indicator_count: 0 },
                ThreatFeed { id: "otx".into(), name: "AlienVault OTX (requires API key)".into(), url: "https://otx.alienvault.com/api/v1/pulses/subscribed".into(), feed_type: "ip".into(), enabled: false, last_updated: None, ttl_secs: 21600, indicator_count: 0 },
                ThreatFeed { id: "misp".into(), name: "MISP Custom Instance".into(), url: "".into(), feed_type: "ip".into(), enabled: false, last_updated: None, ttl_secs: 21600, indicator_count: 0 },
            ],
            blocked_ips: BTreeSet::new(),
            blocked_domains: BTreeSet::new(),
        }
    }
}

impl ThreatIntelState {
    pub fn add_indicator(&mut self, kind: &str, value: &str) -> Result<(), String> {
        let v = value.trim();
        if v.is_empty() || v.len() > 253 || v.contains('\n') || v.contains(' ') {
            return Err("invalid indicator".into());
        }
        match kind {
            "ip" => {
                if !v.bytes().all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/')) {
                    return Err("invalid IP/CIDR indicator".into());
                }
                self.blocked_ips.insert(v.into());
            }
            "domain" => {
                if !v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')) {
                    return Err("invalid domain indicator".into());
                }
                self.blocked_domains.insert(v.to_ascii_lowercase());
            }
            _ => return Err("unsupported indicator kind (use ip|domain)".into()),
        }
        Ok(())
    }

    pub fn render_nft_set(&self) -> String {
        let elems: Vec<String> = self.blocked_ips.iter().filter(|ip| ip.contains('.')).cloned().collect();
        format!(
            "table inet aegis_threat_intel {{\n  set blocked_v4 {{\n    type ipv4_addr;\n    flags interval;\n    elements = {{ {} }}\n  }}\n}}\n",
            elems.join(", ")
        )
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let raw = self.to_json().to_json_string();
        // Keep one backup copy for feed rollback
        if path.exists() {
            let bak = path.with_extension("json.bak");
            let _ = fs::copy(path, bak);
        }
        atomic_write_file(path, raw.as_bytes(), Some(0o640)).map_err(|e| e.to_string())
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(v) = json::parse(&raw) else {
            return Self::default();
        };
        let mut st = Self::default();
        if let Some(Value::Array(arr)) = v.get("blocked_ips") {
            for x in arr {
                if let Some(s) = x.as_str() {
                    st.blocked_ips.insert(s.into());
                }
            }
        }
        if let Some(Value::Array(arr)) = v.get("blocked_domains") {
            for x in arr {
                if let Some(s) = x.as_str() {
                    st.blocked_domains.insert(s.into());
                }
            }
        }
        if let Some(Value::Array(arr)) = v.get("feeds") {
            for f in arr {
                if let Some(id) = f.get_str("id") {
                    if let Some(slot) = st.feeds.iter_mut().find(|x| x.id == id) {
                        slot.enabled = f.get_bool("enabled").unwrap_or(false);
                        slot.last_updated = f.get_u64("last_updated");
                        slot.indicator_count = f.get_u64("indicator_count").unwrap_or(0) as usize;
                    }
                }
            }
        }
        st
    }

    pub fn to_json(&self) -> Value {
        let now = now_epoch();
        obj(vec![
            ("feeds", Value::Array(self.feeds.iter().map(|f| f.to_json()).collect())),
            ("blocked_ips_count", Value::Number(self.blocked_ips.len() as f64)),
            ("blocked_domains_count", Value::Number(self.blocked_domains.len() as f64)),
            ("blocked_ips", Value::Array(self.blocked_ips.iter().cloned().map(Value::String).collect())),
            ("blocked_domains", Value::Array(self.blocked_domains.iter().cloned().map(Value::String).collect())),
            ("checked_at", Value::Number(now as f64)),
        ])
    }
}

pub fn is_public_routable_ip(s: &str) -> bool {
    let Ok(ip) = s.trim().parse::<std::net::IpAddr>() else {
        return false;
    };
    is_public_routable_addr(ip)
}

pub fn is_public_routable_addr(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            let u = u32::from(v4);
            let in_cidr = |net: u32, bits: u32| -> bool {
                let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
                (u & mask) == (net & mask)
            };
            // IANA IPv4 Special-Purpose Address Registry exclusions:
            // 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (CGNAT), 127.0.0.0/8,
            // 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24 (TEST-NET-1),
            // 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24 (TEST-NET-2),
            // 203.0.113.0/24 (TEST-NET-3), 224.0.0.0/4 (Multicast), 240.0.0.0/4 (Reserved/Broadcast)
            !(in_cidr(0x0000_0000, 8)
                || in_cidr(0x0a00_0000, 8)
                || in_cidr(0x6440_0000, 10)
                || in_cidr(0x7f00_0000, 8)
                || in_cidr(0xa9fe_0000, 16)
                || in_cidr(0xac10_0000, 12)
                || in_cidr(0xc000_0000, 24)
                || in_cidr(0xc000_0200, 24)
                || in_cidr(0xc058_6300, 24)
                || in_cidr(0xc0a8_0000, 16)
                || in_cidr(0xc612_0000, 15)
                || in_cidr(0xc633_6400, 24)
                || in_cidr(0xcb00_7100, 24)
                || o[0] >= 224)
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_routable_addr(std::net::IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            let is_unspecified = v6.is_unspecified();
            let is_loopback = v6.is_loopback();
            let is_multicast = v6.is_multicast();
            let is_ula = (seg[0] & 0xfe00) == 0xfc00;
            let is_ll = (seg[0] & 0xffc0) == 0xfe80;
            let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8;
            let is_nat64 = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0;
            let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
            let is_6to4 = seg[0] == 0x2002;
            let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
            !(is_unspecified || is_loopback || is_multicast || is_ula || is_ll || is_doc || is_nat64 || is_discard || is_6to4 || is_teredo)
        }
    }
}

impl ThreatIntelState {
    pub fn public_exchange_indicators(&self) -> Vec<String> {
        self.blocked_ips
            .iter()
            .filter(|ip| is_public_routable_ip(ip))
            .cloned()
            .collect()
    }
}

pub fn default_threat_intel_path() -> PathBuf {
    PathBuf::from("/var/lib/aegis/threat-intel/state.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_and_validates_indicators() {
        let mut st = ThreatIntelState::default();
        st.add_indicator("ip", "198.51.100.10").unwrap();
        st.add_indicator("ip", "198.51.100.10").unwrap();
        st.add_indicator("domain", "Bad.Example").unwrap();
        assert_eq!(st.blocked_ips.len(), 1);
        assert!(st.blocked_domains.contains("bad.example"));
        assert!(st.add_indicator("ip", "1.1.1.1; rm -rf /").is_err());
        assert!(st.render_nft_set().contains("198.51.100.10"));
        assert!(is_public_routable_ip("1.1.1.1"));
        assert!(is_public_routable_ip("2606:4700:4700::1111"));
        assert!(is_public_routable_ip("::ffff:8.8.8.8"));
        // IANA IPv4 & IPv6 Special-Purpose rejections (including TEST-NET-1/2/3 & mapped IPv4)
        for non_pub in [
            "0.0.0.0", "10.200.10.102", "100.64.0.1", "127.0.0.1", "169.254.1.1",
            "172.16.0.1", "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.0.1",
            "198.18.0.1", "198.51.100.77", "203.0.113.5", "224.0.0.1", "240.0.0.1",
            "::", "::1", "::ffff:10.0.0.1", "::ffff:198.51.100.77", "2001:db8::1",
            "fc00::1", "fe80::1", "ff02::1", "64:ff9b::1.1.1.1",
        ] {
            assert!(!is_public_routable_ip(non_pub), "expected non-public: {non_pub}");
        }
        let mut st2 = ThreatIntelState::default();
        st2.add_indicator("ip", "10.200.10.102").unwrap();
        st2.add_indicator("ip", "198.51.100.77").unwrap();
        st2.add_indicator("ip", "8.8.4.4").unwrap();
        assert_eq!(st2.public_exchange_indicators(), vec!["8.8.4.4".to_string()]);
    }
}
