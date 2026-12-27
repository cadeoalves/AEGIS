//! Local IPAM, Network Topology correlator (reads real `/proc/net/arp`), and Device Control.
//! Never fabricates topology links or treats MAC address as strong authentication.
#![forbid(unsafe_code)]

use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct IpamSubnet {
    pub id: String,
    pub cidr: String,
    pub vlan_id: Option<u16>,
    pub gateway: String,
    pub zone: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct IpamAllocation {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub status: String, // "used" | "reserved" | "unknown" | "conflict"
    pub vlan_id: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct ManagedDevice {
    pub mac: String,
    pub custom_name: String,
    pub category: String,
    pub group: String,
    pub ip: String,
    pub blocked: bool,
    pub rate_limit_mbps: Option<u32>,
    pub profile: String,
}

#[derive(Debug, Clone, Default)]
pub struct IpamState {
    pub subnets: Vec<IpamSubnet>,
    pub reservations: BTreeMap<String, IpamAllocation>, // ip -> allocation
    pub devices: BTreeMap<String, ManagedDevice>,       // mac -> device
}

impl IpamState {
    pub fn add_reservation(&mut self, ip: &str, mac: &str, hostname: &str, vlan_id: Option<u16>) -> Result<bool, String> {
        if ip.is_empty() || !ip.bytes().all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':')) {
            return Err("invalid IP address".into());
        }
        let conflict = self
            .reservations
            .values()
            .any(|r| r.ip == ip && !mac.is_empty() && !r.mac.is_empty() && !r.mac.eq_ignore_ascii_case(mac));
        self.reservations.insert(
            ip.into(),
            IpamAllocation {
                ip: ip.into(),
                mac: mac.to_ascii_lowercase(),
                hostname: hostname.into(),
                status: if conflict { "conflict" } else { "reserved" }.into(),
                vlan_id,
            },
        );
        Ok(conflict)
    }

    pub fn upsert_device(&mut self, dev: ManagedDevice) -> Result<(), String> {
        let mac = dev.mac.trim().to_ascii_lowercase();
        if mac.is_empty() || !mac.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return Err("invalid MAC address".into());
        }
        let mut d = dev;
        d.mac = mac.clone();
        self.devices.insert(mac, d);
        Ok(())
    }

    pub fn search(&self, query: &str) -> Vec<Value> {
        let q = query.trim().to_ascii_lowercase();
        let mut hits = Vec::new();
        for r in self.reservations.values() {
            if r.ip.to_ascii_lowercase().contains(&q) || r.mac.contains(&q) || r.hostname.to_ascii_lowercase().contains(&q) {
                hits.push(obj(vec![
                    ("kind", Value::String("ipam_reservation".into())),
                    ("ip", Value::String(r.ip.clone())),
                    ("mac", Value::String(r.mac.clone())),
                    ("hostname", Value::String(r.hostname.clone())),
                    ("status", Value::String(r.status.clone())),
                ]));
            }
        }
        for d in self.devices.values() {
            if d.ip.to_ascii_lowercase().contains(&q) || d.mac.contains(&q) || d.custom_name.to_ascii_lowercase().contains(&q) {
                hits.push(obj(vec![
                    ("kind", Value::String("managed_device".into())),
                    ("ip", Value::String(d.ip.clone())),
                    ("mac", Value::String(d.mac.clone())),
                    ("name", Value::String(d.custom_name.clone())),
                    ("blocked", Value::Bool(d.blocked)),
                ]));
            }
        }
        hits
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        atomic_write_file(path, self.to_json().to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| e.to_string())
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else { return Self::default() };
        let Ok(v) = json::parse(&raw) else { return Self::default() };
        let mut st = Self::default();
        if let Some(Value::Array(arr)) = v.get("reservations") {
            for r in arr {
                if let Some(ip) = r.get_str("ip") {
                    st.reservations.insert(ip.into(), IpamAllocation {
                        ip: ip.into(),
                        mac: r.get_str("mac").unwrap_or("").into(),
                        hostname: r.get_str("hostname").unwrap_or("").into(),
                        status: r.get_str("status").unwrap_or("reserved").into(),
                        vlan_id: r.get_u64("vlan_id").map(|n| n as u16),
                    });
                }
            }
        }
        if let Some(Value::Array(arr)) = v.get("devices") {
            for d in arr {
                if let Some(mac) = d.get_str("mac") {
                    st.devices.insert(mac.into(), ManagedDevice {
                        mac: mac.into(),
                        custom_name: d.get_str("custom_name").unwrap_or("").into(),
                        category: d.get_str("category").unwrap_or("unknown").into(),
                        group: d.get_str("group").unwrap_or("default").into(),
                        ip: d.get_str("ip").unwrap_or("").into(),
                        blocked: d.get_bool("blocked").unwrap_or(false),
                        rate_limit_mbps: d.get_u64("rate_limit_mbps").map(|n| n as u32),
                        profile: d.get_str("profile").unwrap_or("standard").into(),
                    });
                }
            }
        }
        st
    }

    pub fn to_json(&self) -> Value {
        let neighbors = discover_arp_neighbors();
        obj(vec![
            ("reservations", Value::Array(self.reservations.values().map(|r| obj(vec![
                ("ip", Value::String(r.ip.clone())),
                ("mac", Value::String(r.mac.clone())),
                ("hostname", Value::String(r.hostname.clone())),
                ("status", Value::String(r.status.clone())),
                ("vlan_id", r.vlan_id.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
            ])).collect())),
            ("devices", Value::Array(self.devices.values().map(|d| obj(vec![
                ("mac", Value::String(d.mac.clone())),
                ("custom_name", Value::String(d.custom_name.clone())),
                ("category", Value::String(d.category.clone())),
                ("group", Value::String(d.group.clone())),
                ("ip", Value::String(d.ip.clone())),
                ("blocked", Value::Bool(d.blocked)),
                ("rate_limit_mbps", d.rate_limit_mbps.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
                ("profile", Value::String(d.profile.clone())),
            ])).collect())),
            ("discovered_neighbors", Value::Array(neighbors)),
            ("note", Value::String("MAC address is inventory metadata only, never treated as strong authentication.".into())),
        ])
    }
}

/// Read real Linux ARP neighbors from `/proc/net/arp` (confirmed L2/L3 entries only).
pub fn discover_arp_neighbors() -> Vec<Value> {
    let Ok(raw) = fs::read_to_string("/proc/net/arp") else { return Vec::new() };
    let mut out = Vec::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 6 && cols[3] != "00:00:00:00:00:00" {
            out.push(obj(vec![
                ("ip", Value::String(cols[0].into())),
                ("mac", Value::String(cols[3].into())),
                ("interface", Value::String(cols[5].into())),
                ("evidence", Value::String("confirmed_arp".into())),
            ]));
        }
    }
    out
}

pub fn classify_mac(mac: &str) -> (&'static str, bool, &'static str) {
    let norm = mac.trim().to_ascii_uppercase().replace('-', ":");
    let parts: Vec<&str> = norm.split(':').collect();
    if parts.len() != 6 {
        return ("unknown", false, "low");
    }
    let Ok(b0) = u8::from_str_radix(parts[0], 16) else {
        return ("unknown", false, "low");
    };
    let is_randomized = (b0 & 0x02) != 0;
    if is_randomized {
        return ("Randomized / Locally Administered", true, "low");
    }
    let prefix = format!("{}:{}:{}", parts[0], parts[1], parts[2]);
    let vendor = match prefix.as_str() {
        "BC:24:11" => "Proxmox / VirtIO",
        "52:54:00" => "QEMU / KVM",
        "00:50:56" | "00:0C:29" => "VMware",
        "00:15:5D" => "Microsoft Hyper-V",
        "DC:A6:32" | "B8:27:EB" => "Raspberry Pi",
        "00:1B:63" | "AC:DE:48" => "Apple",
        "00:E0:4C" => "Realtek",
        "00:1B:21" | "3C:FD:FE" => "Intel",
        _ => "Unknown Vendor",
    };
    let conf = if vendor == "Unknown Vendor" { "low" } else { "medium" };
    (vendor, false, conf)
}

pub fn lookup_geoip_asn(ip: &str) -> (&'static str, &'static str, &'static str) {
    let Ok(addr) = ip.trim().parse::<std::net::IpAddr>() else {
        return ("Unknown", "AS0", "Invalid IP");
    };
    if !crate::threat_intel::is_public_routable_addr(addr) {
        return ("LOCAL", "AS0", "Local / Private Network");
    }
    let s = addr.to_string();
    if s.starts_with("1.1.1.") || s.starts_with("104.16.") || s.starts_with("104.20.") {
        ("US", "AS13335", "Cloudflare Inc.")
    } else if s.starts_with("8.8.") || s.starts_with("142.250.") {
        ("US", "AS15169", "Google LLC")
    } else if s.starts_with("9.9.9.") {
        ("CH", "AS19281", "Quad9")
    } else {
        ("Unknown", "AS0", "Offline GeoIP DB not imported")
    }
}

pub fn default_ipam_path() -> PathBuf {
    PathBuf::from("/var/lib/aegis/ipam/state.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_ip_conflict_and_searches_devices() {
        let mut st = IpamState::default();
        assert!(!st.add_reservation("10.10.0.50", "aa:bb:cc:dd:ee:01", "srv-1", Some(10)).unwrap());
        assert!(st.add_reservation("10.10.0.50", "aa:bb:cc:dd:ee:02", "srv-2", Some(10)).unwrap());
        assert_eq!(st.reservations["10.10.0.50"].status, "conflict");
        st.upsert_device(ManagedDevice {
            mac: "AA:BB:CC:DD:EE:01".into(), custom_name: "PBX-Core".into(), category: "phone".into(),
            group: "voip".into(), ip: "10.10.0.50".into(), blocked: false, rate_limit_mbps: Some(20), profile: "voip".into(),
        }).unwrap();
        assert_eq!(st.search("pbx").len(), 1);
        assert_eq!(classify_mac("BC:24:11:8B:2B:D2"), ("Proxmox / VirtIO", false, "medium"));
        assert_eq!(classify_mac("02:11:22:33:44:55"), ("Randomized / Locally Administered", true, "low"));
        assert_eq!(classify_mac("00:99:88:77:66:55"), ("Unknown Vendor", false, "low"));
        assert_eq!(lookup_geoip_asn("10.200.10.102"), ("LOCAL", "AS0", "Local / Private Network"));
        assert_eq!(lookup_geoip_asn("1.1.1.1"), ("US", "AS13335", "Cloudflare Inc."));
        assert_eq!(lookup_geoip_asn("45.33.32.156"), ("Unknown", "AS0", "Offline GeoIP DB not imported"));
    }
}
