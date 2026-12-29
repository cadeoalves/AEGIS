//! AEGIS State & Configuration Engine (ASCE) — Phase 17.6.3
//!
//! Provides live Debian runtime state collection, drift detection between desired
//! AEGIS configuration and observed Linux files, read-only import preview, safe
//! adoption (backup-first, never overwrites running configs with empty defaults),
//! unified Device Explorer (DHCP + ARP/NDP), and Netfilter conntrack/nftables
//! snapshot parsing via restricted `aegis-fw-agent` IPC.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`), zero mock data, zero shell calls.

use crate::auth::now_epoch;
use crate::json::{obj, parse, Value};
use crate::signing::sha256_file;
use crate::store::atomic_write_file;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

pub const ASCE_DIR: &str = "/var/lib/aegis/asce";
const ASCE_STATE_FILE: &str = "/var/lib/aegis/asce/state.json";
const BACKUP_ROOT: &str = "/var/lib/aegis/backups";
const SERVICES_DIR: &str = "/var/lib/aegis/services";

fn cmd_out(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn iface_driver(ifname: &str) -> String {
    let link = format!("/sys/class/net/{ifname}/device/driver");
    fs::read_link(link)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_else(|| "virtual".into())
}

/// Parses `/etc/systemd/network/*.network` files into `ifname -> config` map.
pub fn parse_systemd_network_configs() -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    let Ok(rd) = fs::read_dir("/etc/systemd/network") else { return map; };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("network") { continue; }
        let Ok(raw) = fs::read_to_string(&path) else { continue; };
        let mut name = String::new();
        let mut dhcp = "no".to_string();
        let mut addr = String::new();
        let mut gw = String::new();
        let mut ra = String::new();
        for ln in raw.lines() {
            let t = ln.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with('[') { continue; }
            if let Some((k, v)) = t.split_once('=') {
                match k.trim() {
                    "Name" => name = v.trim().to_string(),
                    "DHCP" => dhcp = v.trim().to_string(),
                    "Address" => if addr.is_empty() { addr = v.trim().to_string(); },
                    "Gateway" => gw = v.trim().to_string(),
                    "IPv6AcceptRA" => ra = v.trim().to_string(),
                    _ => {}
                }
            }
        }
        if !name.is_empty() {
            map.insert(name.clone(), obj(vec![
                ("source_file", Value::String(path.display().to_string())),
                ("dhcp", Value::String(dhcp)),
                ("address", Value::String(addr)),
                ("gateway", Value::String(gw)),
                ("ipv6_accept_ra", Value::String(ra)),
                ("sha256", Value::String(sha256_file(&path).unwrap_or_default())),
            ]));
        }
    }
    map
}

pub fn collect_routes() -> Vec<Value> {
    let Some(raw) = cmd_out("ip", &["-j", "route"]) else { return Vec::new(); };
    match parse(&raw) {
        Ok(Value::Array(arr)) => arr,
        _ => Vec::new(),
    }
}

pub fn collect_neighbors() -> Vec<Value> {
    let Some(raw) = cmd_out("ip", &["-j", "neigh"]) else { return Vec::new(); };
    let Ok(Value::Array(arr)) = parse(&raw) else { return Vec::new(); };
    let mut out = Vec::new();
    for item in arr {
        let state = item.get("state")
            .and_then(|v| match v { Value::Array(a) => a.first().and_then(|x| x.as_str()).map(|s| s.to_string()), _ => None })
            .unwrap_or_else(|| "UNKNOWN".into());
        out.push(obj(vec![
            ("ip", Value::String(item.get_str("dst").unwrap_or("").into())),
            ("dev", Value::String(item.get_str("dev").unwrap_or("").into())),
            ("mac", Value::String(item.get_str("lladdr").unwrap_or("").to_ascii_lowercase())),
            ("state", Value::String(state)),
        ]));
    }
    out
}

pub fn collect_interfaces() -> Vec<Value> {
    let net_cfgs = parse_systemd_network_configs();
    let assigned_roles = crate::services::dhcp_interfaces();
    let routes = collect_routes();
    let default_gw = routes.iter().find(|r| r.get_str("dst") == Some("default"));
    let wan_if = default_gw.and_then(|r| r.get_str("dev")).unwrap_or("").to_string();
    let gw_ip = default_gw.and_then(|r| r.get_str("gateway")).unwrap_or("").to_string();

    let Some(raw) = cmd_out("ip", &["-j", "-s", "addr"]) else { return Vec::new(); };
    let Ok(Value::Array(arr)) = parse(&raw) else { return Vec::new(); };
    let mut out = Vec::new();
    for it in arr {
        let ifname = it.get_str("ifname").unwrap_or("").to_string();
        if ifname == "lo" || ifname.is_empty() { continue; }
        let mut ipv4s = Vec::new();
        let mut ipv6s = Vec::new();
        let mut is_dhcp_live = false;
        if let Some(Value::Array(ai)) = it.get("addr_info") {
            for a in ai {
                let fam = a.get_str("family").unwrap_or("");
                let local = a.get_str("local").unwrap_or("");
                let pfx = a.get_u64("prefixlen").unwrap_or(0);
                if fam == "inet" {
                    ipv4s.push(Value::String(format!("{local}/{pfx}")));
                    if a.get_bool("dynamic").unwrap_or(false) { is_dhcp_live = true; }
                } else if fam == "inet6" {
                    ipv6s.push(Value::String(format!("{local}/{pfx}")));
                }
            }
        }
        let stats = it.get("stats64").or_else(|| it.get("stats"));
        let rx = stats.and_then(|s| s.get("rx"));
        let tx = stats.and_then(|s| s.get("tx"));
        let role = assigned_roles.iter().find(|v| v.get_str("name") == Some(ifname.as_str()))
            .and_then(|v| v.get_str("role")).unwrap_or(if ifname == wan_if { "WAN" } else { "OTHER" });
        let cfg = net_cfgs.get(&ifname).cloned().unwrap_or(Value::Null);
        let speed = read_trimmed(&format!("/sys/class/net/{ifname}/speed"))
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&v| v > 0)
            .map(|v| Value::Number(v as f64))
            .unwrap_or(Value::Null);
        out.push(obj(vec![
            ("ifname", Value::String(ifname.clone())),
            ("role", Value::String(role.into())),
            ("operstate", Value::String(it.get_str("operstate").unwrap_or("UNKNOWN").into())),
            ("mac", Value::String(it.get_str("address").unwrap_or("").to_ascii_uppercase())),
            ("mtu", Value::Number(it.get_u64("mtu").unwrap_or(0) as f64)),
            ("driver", Value::String(iface_driver(&ifname))),
            ("speed_mbps", speed),
            ("dhcp", Value::Bool(is_dhcp_live)),
            ("gateway", Value::String(if ifname == wan_if { gw_ip.clone() } else { String::new() })),
            ("ipv4", Value::Array(ipv4s)),
            ("ipv6", Value::Array(ipv6s)),
            ("rx_bytes", Value::Number(rx.and_then(|x| x.get_u64("bytes")).unwrap_or(0) as f64)),
            ("tx_bytes", Value::Number(tx.and_then(|x| x.get_u64("bytes")).unwrap_or(0) as f64)),
            ("rx_packets", Value::Number(rx.and_then(|x| x.get_u64("packets")).unwrap_or(0) as f64)),
            ("tx_packets", Value::Number(tx.and_then(|x| x.get_u64("packets")).unwrap_or(0) as f64)),
            ("rx_errors", Value::Number(rx.and_then(|x| x.get_u64("errors")).unwrap_or(0) as f64)),
            ("tx_errors", Value::Number(tx.and_then(|x| x.get_u64("errors")).unwrap_or(0) as f64)),
            ("rx_dropped", Value::Number(rx.and_then(|x| x.get_u64("dropped")).unwrap_or(0) as f64)),
            ("tx_dropped", Value::Number(tx.and_then(|x| x.get_u64("dropped")).unwrap_or(0) as f64)),
            ("networkd_config", cfg),
        ]));
    }
    out
}

/// Discovers real dnsmasq configuration from `/etc/dnsmasq.d/*.conf` and correlates active leases with ARP/NDP.
pub fn collect_dhcp_runtime() -> Value {
    let mut cfg_path = String::new();
    let mut interface = String::new();
    let mut listen_addr = String::new();
    let mut pool_start = String::new();
    let mut pool_end = String::new();
    let mut netmask = String::new();
    let mut lease_time = String::new();
    let mut router = String::new();
    let mut dns_server = String::new();
    let mut domain = String::new();
    let mut mtu: u64 = 0;
    let mut upstreams = Vec::new();
    let mut reservations = Vec::new();
    let mut except_ifs = Vec::new();
    let mut sha = String::new();
    let mut runtime_scopes: Vec<Value> = Vec::new();

    let lab = Path::new("/etc/systemd/system/aegis-lab-dnsmasq.service").exists();
    let unit = if lab { "aegis-lab-dnsmasq" } else { "dnsmasq" };
    let candidate = Path::new(if lab { "/etc/dnsmasq.d/aegis-lab-lan.conf" } else { "/etc/dnsmasq.d/aegis-dhcpv4.conf" });
    if candidate.exists() {
        cfg_path = candidate.display().to_string();
        sha = sha256_file(candidate).unwrap_or_default();
        if let Ok(raw) = fs::read_to_string(candidate) {
            for ln in raw.lines() {
                let t = ln.trim();
                if t.is_empty() || t.starts_with('#') { continue; }
                if let Some((k, v)) = t.split_once('=') {
                    let key = k.trim();
                    let val = v.trim();
                    match key {
                        "interface" => interface = val.into(),
                        "except-interface" => except_ifs.push(Value::String(val.into())),
                        "listen-address" => listen_addr = val.into(),
                        "domain" => domain = val.into(),
                        "server" => upstreams.push(Value::String(val.into())),
                        "dhcp-range" => {
                            let parts: Vec<&str> = val.split(',').collect();
                            if parts.len() >= 6 && parts[0].starts_with("tag:") && parts[1].starts_with("set:aegis_scope_") {
                                runtime_scopes.push(obj(vec![
                                    ("interface", Value::String(parts[0][4..].into())),
                                    ("pool_start", Value::String(parts[2].into())),
                                    ("pool_end", Value::String(parts[3].into())),
                                    ("netmask", Value::String(parts[4].into())),
                                    ("lease_time", Value::String(parts[5].into())),
                                ]));
                            } else if parts.len() >= 3 && parts[0].parse::<std::net::Ipv4Addr>().is_ok() && parts[1].parse::<std::net::Ipv4Addr>().is_ok() {
                                pool_start = parts[0].into();
                                pool_end = parts[1].into();
                                if parts[2].parse::<std::net::Ipv4Addr>().is_ok() {
                                    netmask = parts[2].into();
                                    lease_time = parts.get(3).copied().unwrap_or("").into();
                                } else { lease_time = parts[2].into(); }
                            }
                        }
                        "dhcp-option" => {
                            if let Some(r) = val.strip_prefix("option:router,") { router = r.into(); }
                            else if let Some(d) = val.strip_prefix("option:dns-server,") { dns_server = d.into(); }
                            else if let Some(m) = val.strip_prefix("option:mtu,") { mtu = m.parse().unwrap_or(0); }
                            else if let Some(dm) = val.strip_prefix("option:domain-name,") { if domain.is_empty() { domain = dm.into(); } }
                        }
                        "dhcp-host" => {
                            let parts: Vec<&str> = val.split(',').collect();
                            if parts.len() >= 2 {
                                reservations.push(obj(vec![
                                    ("mac", Value::String(parts[0].to_ascii_lowercase())),
                                    ("ip", Value::String(parts.iter().skip(1).find(|p| p.parse::<std::net::Ipv4Addr>().is_ok()).copied().unwrap_or("").into())),
                                    ("hostname", Value::String(parts.iter().skip(1).find(|p| p.parse::<std::net::Ipv4Addr>().is_err()).copied().unwrap_or("").into())),
                                ]));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let svc_state = cmd_out("systemctl", &["is-active", unit])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "inactive".into());

    let neighs = collect_neighbors();
    let now = now_epoch();
    let mut leases = Vec::new();
    let lease_file = "/var/lib/misc/dnsmasq.leases";
    if let Ok(raw) = fs::read_to_string(lease_file) {
        for ln in raw.lines() {
            let p: Vec<&str> = ln.split_whitespace().collect();
            if p.len() < 4 { continue; }
            let exp: u64 = p[0].parse().unwrap_or(0);
            let mac = p[1].to_ascii_lowercase();
            let ip = p[2].to_string();
            let host = if p[3] == "*" { "" } else { p[3] }.to_string();
            let cid = p.get(4).copied().unwrap_or("").to_string();
            let neigh_state = neighs.iter()
                .find(|n| n.get_str("ip") == Some(ip.as_str()) || n.get_str("mac") == Some(mac.as_str()))
                .and_then(|n| n.get_str("state"))
                .unwrap_or("UNOBSERVED")
                .to_string();
            let is_reserved = reservations.iter().any(|r| r.get_str("mac") == Some(mac.as_str()));
            let rem = if exp == 0 { 0 } else { exp.saturating_sub(now) };
            let lease_iface = if runtime_scopes.is_empty() { interface.clone() } else {
                runtime_scopes.iter().find(|scope| {
                    let parse = |s: &str| s.parse::<std::net::Ipv4Addr>().ok().map(u32::from);
                    match (parse(&ip),parse(scope.get_str("pool_start").unwrap_or("")),parse(scope.get_str("netmask").unwrap_or(""))) {
                        (Some(a),Some(b),Some(m)) => a & m == b & m,
                        _ => false,
                    }
                }).and_then(|s| s.get_str("interface")).unwrap_or("").to_string()
            };
            leases.push(obj(vec![
                ("expires_epoch", Value::Number(exp as f64)),
                ("remaining_secs", Value::Number(rem as f64)),
                ("expired", Value::Bool(exp > 0 && exp <= now)),
                ("mac", Value::String(mac.to_ascii_uppercase())),
                ("ip", Value::String(ip)),
                ("hostname", Value::String(host)),
                ("client_id", Value::String(cid)),
                ("interface", Value::String(lease_iface)),
                ("neighbor_state", Value::String(neigh_state.clone())),
                ("online_observed", Value::Bool(neigh_state == "REACHABLE")),
                ("reserved", Value::Bool(is_reserved)),
            ]));
        }
    }

    let subnet = match (pool_start.parse::<std::net::Ipv4Addr>(), netmask.parse::<std::net::Ipv4Addr>()) {
        (Ok(ip), Ok(mask)) => {
            let m = u32::from(mask);
            let prefix = m.leading_ones();
            let canonical = if prefix == 0 { 0 } else { u32::MAX << (32-prefix) };
            if m == canonical { format!("{}/{}", std::net::Ipv4Addr::from(u32::from(ip) & m), prefix) } else { String::new() }
        }
        _ => crate::services::dhcp_interfaces().iter().find(|i| i.get_str("name") == Some(interface.as_str())).and_then(|i| {
            let (ip,p) = i.get_str("cidr")?.split_once('/')?;
            let ip = ip.parse::<std::net::Ipv4Addr>().ok()?;
            let p = p.parse::<u32>().ok()?;
            if p > 32 { return None; }
            let m = if p == 0 { 0 } else { u32::MAX << (32-p) };
            Some(format!("{}/{}",std::net::Ipv4Addr::from(u32::from(ip)&m),p))
        }).unwrap_or_default(),
    };

    obj(vec![
        ("engine", Value::String("dnsmasq".into())),
        ("service_unit", Value::String(format!("{unit}.service"))),
        ("service_state", Value::String(svc_state.clone())),
        ("running", Value::Bool(svc_state == "active" && (!runtime_scopes.is_empty() || (!interface.is_empty() && !pool_start.is_empty() && !pool_end.is_empty())))),
        ("config_file", Value::String(cfg_path)),
        ("config_sha256", Value::String(sha)),
        ("scopes", Value::Array(runtime_scopes)),
        ("interface", Value::String(interface)),
        ("except_interfaces", Value::Array(except_ifs)),
        ("listen_address", Value::String(listen_addr)),
        ("subnet", Value::String(subnet)),
        ("pool_start", Value::String(pool_start)),
        ("pool_end", Value::String(pool_end)),
        ("netmask", Value::String(netmask)),
        ("lease_time", Value::String(lease_time)),
        ("gateway", Value::String(router)),
        ("dns_servers", Value::String(dns_server)),
        ("domain", Value::String(domain)),
        ("mtu", Value::Number(mtu as f64)),
        ("upstreams", Value::Array(upstreams)),
        ("reservations", Value::Array(reservations)),
        ("leases", Value::Array(leases)),
    ])
}

/// Unified Device Explorer correlating DHCP leases + live ARP/NDP neighbors.
pub fn collect_devices() -> Value {
    let dhcp = collect_dhcp_runtime();
    let neighs = collect_neighbors();
    let mut by_key: BTreeMap<String, Value> = BTreeMap::new();

    if let Some(Value::Array(leases)) = dhcp.get("leases") {
        for l in leases {
            let ip = l.get_str("ip").unwrap_or("").to_string();
            let mac = l.get_str("mac").unwrap_or("").to_ascii_uppercase();
            if ip.is_empty() { continue; }
            let online = l.get_bool("online_observed").unwrap_or(false);
            by_key.insert(ip.clone(), obj(vec![
                ("ip", Value::String(ip)),
                ("mac", Value::String(mac)),
                ("hostname", Value::String(l.get_str("hostname").unwrap_or("").into())),
                ("interface", Value::String(l.get_str("interface").unwrap_or("").into())),
                ("source", Value::String("dhcp+arp".into())),
                ("neighbor_state", Value::String(l.get_str("neighbor_state").unwrap_or("UNOBSERVED").into())),
                ("activity", Value::String(if online { "online_observed" } else { "lease_only" }.into())),
                ("reserved", Value::Bool(l.get_bool("reserved").unwrap_or(false))),
                ("lease_remaining_secs", Value::Number(l.get_u64("remaining_secs").unwrap_or(0) as f64)),
            ]));
        }
    }

    for n in &neighs {
        let ip = n.get_str("ip").unwrap_or("").to_string();
        if ip.is_empty() || by_key.contains_key(&ip) { continue; }
        let st = n.get_str("state").unwrap_or("UNKNOWN").to_string();
        by_key.insert(ip.clone(), obj(vec![
            ("ip", Value::String(ip)),
            ("mac", Value::String(n.get_str("mac").unwrap_or("").to_ascii_uppercase())),
            ("hostname", Value::String(String::new())),
            ("interface", Value::String(n.get_str("dev").unwrap_or("").into())),
            ("source", Value::String("arp_ndp_only".into())),
            ("neighbor_state", Value::String(st.clone())),
            ("activity", Value::String(if st == "REACHABLE" { "online_observed" } else { "stale" }.into())),
            ("reserved", Value::Bool(false)),
            ("lease_remaining_secs", Value::Number(0.0)),
        ]));
    }

    let list: Vec<Value> = by_key.into_values().collect();
    let online = list.iter().filter(|d| d.get_str("activity") == Some("online_observed")).count();
    obj(vec![
        ("timestamp_epoch", Value::Number(now_epoch() as f64)),
        ("total", Value::Number(list.len() as f64)),
        ("online_observed", Value::Number(online as f64)),
        ("devices", Value::Array(list)),
    ])
}

pub fn collect_services_health() -> Vec<Value> {
    let units = [
        ("systemd-networkd", "Networkd (WAN/MGMT/LAN)"),
        ("nftables", "Firewall nftables"),
        ("aegis-fw-agent", "AEGIS Privileged IPC Agent"),
        ("aegis-web", "AEGIS Web Admin Backend"),
        ("aegis-dns-proxy", "AEGIS DNS Intelligence Proxy"),
        ("aegis-lab-dnsmasq", "DHCPv4 & DNS (ens20 / vmbr2)"),
        ("nginx", "HTTPS Reverse Proxy"),
        ("aegis-update-server", "AGP Update Server"),
        ("aegis-clusterd", "AAC Cluster Daemon"),
        ("chrony", "NTP (Chrony)"),
        ("qemu-guest-agent", "QEMU Guest Agent"),
        ("suricata", "IDS/IPS (Suricata)"),
        ("unbound", "Unbound DNSSEC Resolver"),
        ("kea-dhcp4-server", "Kea DHCPv4"),
        ("radvd", "IPv6 Router Advertisements"),
        ("haproxy", "HAProxy Reverse Proxy"),
    ];
    let mut out = Vec::new();
    for (unit, label) in units {
        let mut st = Command::new("systemctl")
            .args(["is-active", unit])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into());
        if st == "unknown" {
            let active_fallback = match unit {
                "nftables" => Path::new("/sys/module/nf_tables").exists(),
                "aegis-web" => true,
                "aegis-fw-agent" => Path::new("/run/aegis/fw-agent.sock").exists(),
                "chrony" => Command::new("pgrep").args(["-x", "chronyd"]).status().map(|s| s.success()).unwrap_or(false),
                "qemu-guest-agent" => Command::new("pgrep").args(["-x", "qemu-ga"]).status().map(|s| s.success()).unwrap_or(false),
                "aegis-lab-dnsmasq" => Command::new("pgrep").args(["-x", "dnsmasq"]).status().map(|s| s.success()).unwrap_or(false),
                "kea-dhcp4-server" => Command::new("pgrep").args(["-x", "kea-dhcp4"]).status().map(|s| s.success()).unwrap_or(false),
                proc_name => Command::new("pgrep").args(["-x", proc_name]).status().map(|s| s.success()).unwrap_or(false),
            };
            if active_fallback {
                st = "active".into();
            }
        }
        let enabled = Command::new("systemctl")
            .args(["is-enabled", unit])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into());
        out.push(obj(vec![
            ("unit", Value::String(unit.into())),
            ("label", Value::String(label.into())),
            ("state", Value::String(st.clone())),
            ("active", Value::Bool(st == "active")),
            ("enabled", Value::String(enabled)),
        ]));
    }
    out
}

pub fn collect_chrony() -> Value {
    let Some(raw) = cmd_out("chronyc", &["tracking"]) else {
        return obj(vec![("status", Value::String("UNKNOWN".into()))]);
    };
    let mut ref_id = String::new();
    let mut stratum = 0u64;
    let mut offset_ms = 0.0f64;
    let mut leap = String::new();
    for ln in raw.lines() {
        if let Some((k, v)) = ln.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "Reference ID" => ref_id = val.into(),
                "Stratum" => stratum = val.parse().unwrap_or(0),
                "Leap status" => leap = val.into(),
                "System time" => {
                    if let Some(num) = val.split_whitespace().next().and_then(|n| n.parse::<f64>().ok()) {
                        offset_ms = (num * 1000.0 * 100.0).round() / 100.0;
                    }
                }
                _ => {}
            }
        }
    }
    obj(vec![
        ("status", Value::String(if leap == "Normal" { "IN_SYNC" } else { "UNSYNC" }.into())),
        ("reference", Value::String(ref_id)),
        ("stratum", Value::Number(stratum as f64)),
        ("offset_ms", Value::Number(offset_ms)),
        ("leap_status", Value::String(leap)),
    ])
}

pub fn collect_system() -> Value {
    let uptime_secs = read_trimmed("/proc/uptime")
        .and_then(|s| s.split_whitespace().next().and_then(|n| n.parse::<f64>().ok()))
        .unwrap_or(0.0);
    let load1 = read_trimmed("/proc/loadavg")
        .and_then(|s| s.split_whitespace().next().and_then(|n| n.parse::<f64>().ok()))
        .unwrap_or(0.0);
    let mut mem_total_kb = 0u64;
    let mut mem_avail_kb = 0u64;
    if let Ok(raw) = fs::read_to_string("/proc/meminfo") {
        for ln in raw.lines() {
            let p: Vec<&str> = ln.split_whitespace().collect();
            if p.len() >= 2 {
                if p[0] == "MemTotal:" { mem_total_kb = p[1].parse().unwrap_or(0); }
                else if p[0] == "MemAvailable:" { mem_avail_kb = p[1].parse().unwrap_or(0); }
            }
        }
    }
    let mem_used_kb = mem_total_kb.saturating_sub(mem_avail_kb);
    let (disk_total_kb, disk_used_kb) = cmd_out("df", &["-k", "/"])
        .and_then(|s| s.lines().nth(1).map(|l| l.to_string()))
        .map(|l| {
            let p: Vec<&str> = l.split_whitespace().collect();
            if p.len() >= 3 {
                (p[1].parse::<u64>().unwrap_or(0), p[2].parse::<u64>().unwrap_or(0))
            } else { (0, 0) }
        })
        .unwrap_or((0, 0));
    let conntrack_count = read_trimmed("/proc/sys/net/netfilter/nf_conntrack_count")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let conntrack_max = read_trimmed("/proc/sys/net/netfilter/nf_conntrack_max")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let hostname = read_trimmed("/etc/hostname").unwrap_or_else(|| "aegis-fw".into());
    let version = read_trimmed("/etc/aegis/version").unwrap_or_else(|| "unknown".into());
    let kernel = cmd_out("uname", &["-r"]).map(|s| s.trim().to_string()).unwrap_or_default();

    obj(vec![
        ("hostname", Value::String(hostname)),
        ("version", Value::String(version)),
        ("kernel", Value::String(kernel)),
        ("uptime_secs", Value::Number(uptime_secs)),
        ("load1", Value::Number(load1)),
        ("mem_total_bytes", Value::Number((mem_total_kb * 1024) as f64)),
        ("mem_used_bytes", Value::Number((mem_used_kb * 1024) as f64)),
        ("disk_total_bytes", Value::Number((disk_total_kb * 1024) as f64)),
        ("disk_used_bytes", Value::Number((disk_used_kb * 1024) as f64)),
        ("conntrack_count", Value::Number(conntrack_count as f64)),
        ("conntrack_max", Value::Number(conntrack_max as f64)),
    ])
}

/// Parses `nft -j list ruleset` output (invoked inside privileged `aegis-fw-agent`) into concise rule + counter rows.
pub fn parse_nft_snapshot_json(raw: &str) -> Result<Value, String> {
    let parsed = parse(raw).map_err(|e| format!("nft json parse error: {e:?}"))?;
    let Some(Value::Array(items)) = parsed.get("nftables") else {
        return Err("missing nftables array".into());
    };
    let mut tables = Vec::new();
    let mut rules = Vec::new();
    let mut wan_drop_pkts = 0u64;
    let mut wan_drop_bytes = 0u64;
    let mut lab_fwd_pkts = 0u64;
    let mut lab_fwd_bytes = 0u64;
    let mut lab_blk_pkts = 0u64;
    let mut nat_snat_pkts = 0u64;

    for it in items {
        if let Some(t) = it.get("table") {
            tables.push(obj(vec![
                ("family", Value::String(t.get_str("family").unwrap_or("").into())),
                ("name", Value::String(t.get_str("name").unwrap_or("").into())),
            ]));
        } else if let Some(r) = it.get("rule") {
            let tbl = r.get_str("table").unwrap_or("").to_string();
            let fam = r.get_str("family").unwrap_or("").to_string();
            let ch = r.get_str("chain").unwrap_or("").to_string();
            let handle = r.get_u64("handle").unwrap_or(0);
            let comment = r.get_str("comment").unwrap_or("").to_string();
            let mut pkts = 0u64;
            let mut bytes = 0u64;
            let mut action = String::from("match");
            if let Some(Value::Array(exprs)) = r.get("expr") {
                for ex in exprs {
                    if let Some(c) = ex.get("counter") {
                        pkts = c.get_u64("packets").unwrap_or(0);
                        bytes = c.get_u64("bytes").unwrap_or(0);
                    } else if ex.get("accept").is_some() { action = "accept".into(); }
                    else if ex.get("drop").is_some() { action = "drop".into(); }
                    else if ex.get("masquerade").is_some() { action = "masquerade".into(); }
                    else if ex.get("reject").is_some() { action = "reject".into(); }
                }
            }
            if comment == "wan_drop_unsolicited" || comment == "wan_default_deny_input" {
                wan_drop_pkts += pkts;
                wan_drop_bytes += bytes;
            }
            if comment == "lab_to_wan" || comment == "wan_to_lab_est" {
                lab_fwd_pkts += pkts;
                lab_fwd_bytes += bytes;
            }
            if comment.starts_with("lab_block_prod") {
                lab_blk_pkts += pkts;
            }
            if comment == "lab_lan_to_wan_snat" {
                nat_snat_pkts += pkts;
            }
            rules.push(obj(vec![
                ("family", Value::String(fam)),
                ("table", Value::String(tbl)),
                ("chain", Value::String(ch)),
                ("handle", Value::Number(handle as f64)),
                ("action", Value::String(action)),
                ("comment", Value::String(comment)),
                ("packets", Value::Number(pkts as f64)),
                ("bytes", Value::Number(bytes as f64)),
            ]));
        }
    }

    Ok(obj(vec![
        ("status", Value::String("OK".into())),
        ("timestamp_epoch", Value::Number(now_epoch() as f64)),
        ("tables", Value::Array(tables)),
        ("rule_count", Value::Number(rules.len() as f64)),
        ("wan_drop_packets", Value::Number(wan_drop_pkts as f64)),
        ("wan_drop_bytes", Value::Number(wan_drop_bytes as f64)),
        ("lab_forwarded_packets", Value::Number(lab_fwd_pkts as f64)),
        ("lab_forwarded_bytes", Value::Number(lab_fwd_bytes as f64)),
        ("lab_blocked_prod_packets", Value::Number(lab_blk_pkts as f64)),
        ("nat_snat_packets", Value::Number(nat_snat_pkts as f64)),
        ("rules", Value::Array(rules)),
    ]))
}

/// Parses `/proc/net/nf_conntrack` (bounded, no shell!).
pub fn parse_conntrack_proc(raw: &str, filter: &str, limit: usize) -> Value {
    let f = filter.trim().to_ascii_lowercase();
    let lim = limit.clamp(1, 200);
    let mut rows = Vec::new();
    let mut total = 0usize;
    for ln in raw.lines() {
        let parts: Vec<&str> = ln.split_whitespace().collect();
        if parts.len() < 6 { continue; }
        if !f.is_empty() && !ln.to_ascii_lowercase().contains(&f) { continue; }
        total += 1;
        if rows.len() >= lim { continue; }
        let proto = parts[2].to_string();
        let timeout: u64 = parts[4].parse().unwrap_or(0);
        let state = if parts[5].contains('=') { String::new() } else { parts[5].to_string() };
        let mut src = String::new();
        let mut dst = String::new();
        let mut sport = String::new();
        let mut dport = String::new();
        let mut pkts = 0u64;
        let mut bytes = 0u64;
        for tok in &parts[5..] {
            if let Some((k, v)) = tok.split_once('=') {
                match k {
                    "src" if src.is_empty() => src = v.into(),
                    "dst" if dst.is_empty() => dst = v.into(),
                    "sport" if sport.is_empty() => sport = v.into(),
                    "dport" if dport.is_empty() => dport = v.into(),
                    "packets" => pkts += v.parse::<u64>().unwrap_or(0),
                    "bytes" => bytes += v.parse::<u64>().unwrap_or(0),
                    _ => {}
                }
            }
        }
        rows.push(obj(vec![
            ("proto", Value::String(proto)),
            ("state", Value::String(state)),
            ("src", Value::String(src)),
            ("sport", Value::String(sport)),
            ("dst", Value::String(dst)),
            ("dport", Value::String(dport)),
            ("timeout_secs", Value::Number(timeout as f64)),
            ("packets", Value::Number(pkts as f64)),
            ("bytes", Value::Number(bytes as f64)),
        ]));
    }
    obj(vec![
        ("timestamp_epoch", Value::Number(now_epoch() as f64)),
        ("total_matching", Value::Number(total as f64)),
        ("returned", Value::Number(rows.len() as f64)),
        ("connections", Value::Array(rows)),
    ])
}

/// Computes drift/reconciliation status across real Debian configs vs managed AEGIS state.
pub fn reconcile_status() -> Value {
    let saved = fs::read_to_string(ASCE_STATE_FILE).ok().and_then(|s| parse(&s).ok());
    let saved_hashes = saved.as_ref().and_then(|v| v.get("hashes"));

    let items: &[(&str, &str, &str, &str)] = &[
        ("interfaces_wan", "/etc/systemd/network/20-aegis-wan.network", "systemd-networkd", "ens18 WAN DHCP"),
        ("interfaces_mgmt", "/etc/systemd/network/10-aegis-admin.network", "systemd-networkd", "ens19 Management"),
        ("interfaces_lan", "/etc/systemd/network/30-aegis-lab-lan.network", "systemd-networkd", "ens20 Isolated Lab LAN"),
        ("dhcpv4_dnsmasq", "/etc/dnsmasq.d/aegis-lab-lan.conf", "aegis-lab-dnsmasq", "DHCPv4 & DNS (vmbr2)"),
        ("firewall_nft", "/etc/nftables.conf", "nftables", "nftables ruleset (mgmt/wan_guard/nat)"),
        ("ntp_chrony", "/etc/chrony/conf.d/aegis.conf", "chrony", "NTP Chrony configuration"),
        ("ipv6_radvd", "/etc/radvd.conf", "radvd", "IPv6 Router Advertisements"),
        ("dns_unbound_ta", "/var/lib/unbound/root.key", "unbound", "DNSSEC Trust Anchor"),
    ];

    let mut rows = Vec::new();
    let mut in_sync = 0usize;
    let mut drift = 0usize;
    let mut unmanaged = 0usize;

    for (id, path_str, owner_unit, label) in items {
        let p = Path::new(path_str);
        let exists = p.exists();
        let live_hash = if exists { sha256_file(p).unwrap_or_default() } else { String::new() };
        let recorded = saved_hashes.and_then(|m| m.get_str(id)).unwrap_or("");
        let status = if !exists {
            "UNKNOWN"
        } else if recorded.is_empty() {
            unmanaged += 1;
            "UNMANAGED"
        } else if recorded == live_hash {
            in_sync += 1;
            "IN_SYNC"
        } else {
            drift += 1;
            "DRIFT_DETECTED"
        };
        rows.push(obj(vec![
            ("id", Value::String((*id).into())),
            ("label", Value::String((*label).into())),
            ("path", Value::String((*path_str).into())),
            ("service", Value::String((*owner_unit).into())),
            ("exists", Value::Bool(exists)),
            ("status", Value::String(status.into())),
            ("observed_sha256", Value::String(live_hash)),
            ("managed_sha256", Value::String(recorded.into())),
        ]));
    }

    let overall = if drift > 0 {
        "DRIFT_DETECTED"
    } else if unmanaged > 0 {
        "UNMANAGED"
    } else {
        "IN_SYNC"
    };

    obj(vec![
        ("timestamp_epoch", Value::Number(now_epoch() as f64)),
        ("overall_status", Value::String(overall.into())),
        ("in_sync", Value::Number(in_sync as f64)),
        ("drift_detected", Value::Number(drift as f64)),
        ("unmanaged", Value::Number(unmanaged as f64)),
        ("subsystems", Value::Array(rows)),
    ])
}

pub fn import_preview() -> Value {
    let dhcp = collect_dhcp_runtime();
    let ifaces = collect_interfaces();
    let chrony = collect_chrony();
    let rec = reconcile_status();
    obj(vec![
        ("mode", Value::String("read_only_preview".into())),
        ("will_modify_linux", Value::Bool(false)),
        ("dhcpv4_discovered", dhcp),
        ("interfaces_discovered", Value::Array(ifaces)),
        ("chrony_discovered", chrony),
        ("reconciliation", rec),
    ])
}

/// Safely adopts observed Debian configs into AEGIS managed state (`/var/lib/aegis/services/` & `asce/state.json`).
/// Creates backups first; NEVER overwrites live Linux files!
pub fn import_apply() -> Result<Value, String> {
    let ts = now_epoch();
    let bdir = Path::new(BACKUP_ROOT).join(format!("asce-import-{ts}"));
    fs::create_dir_all(&bdir).map_err(|e| format!("backup mkdir failed: {e}"))?;
    fs::create_dir_all(ASCE_DIR).map_err(|e| format!("asce mkdir failed: {e}"))?;
    fs::create_dir_all(SERVICES_DIR).map_err(|e| format!("services mkdir failed: {e}"))?;

    // Backup existing managed dhcpv4.json if present
    let dhcp_managed = Path::new(SERVICES_DIR).join("dhcpv4.json");
    if dhcp_managed.exists() {
        let _ = fs::copy(&dhcp_managed, bdir.join("dhcpv4.json.prev"));
    }

    // Import live dnsmasq DHCPv4 configuration into managed JSON without touching /etc/dnsmasq.d!
    let dhcp = collect_dhcp_runtime();
    if dhcp.get_bool("running").unwrap_or(false) && !dhcp.get_str("interface").unwrap_or("").is_empty() {
        let imported = obj(vec![
            ("enabled", Value::Bool(true)),
            ("engine", Value::String("dnsmasq".into())),
            ("interface", Value::String(dhcp.get_str("interface").unwrap_or("").into())),
            ("subnet", Value::String(dhcp.get_str("subnet").unwrap_or("").into())),
            ("pool_start", Value::String(dhcp.get_str("pool_start").unwrap_or("").into())),
            ("pool_end", Value::String(dhcp.get_str("pool_end").unwrap_or("").into())),
            ("gateway", Value::String(dhcp.get_str("gateway").unwrap_or("").into())),
            ("dns_servers", Value::String(dhcp.get_str("dns_servers").unwrap_or("").into())),
            ("domain", Value::String(dhcp.get_str("domain").unwrap_or("aegis.lab").into())),
            ("lease_time", Value::String(dhcp.get_str("lease_time").unwrap_or("3600s").into())),
            ("max_lease_time", Value::String("24h".into())),
            ("mtu", Value::Number(dhcp.get_u64("mtu").unwrap_or(1400) as f64)),
            ("ntp_server", Value::String(String::new())),
            ("pxe_filename", Value::String(String::new())),
            ("tftp_server", Value::String(String::new())),
            ("reservations", dhcp.get("reservations").cloned().unwrap_or(Value::Array(Vec::new()))),
            ("provenance", Value::String("asce_imported_from_live_debian".into())),
            ("imported_epoch", Value::Number(ts as f64)),
        ]);
        crate::services::validate_dhcpv4_config(&imported)?;
        atomic_write_file(&dhcp_managed, imported.to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| format!("save dhcpv4.json failed: {e}"))?;
    }

    // Record observed SHA-256 baseline hashes in asce/state.json
    let rec = reconcile_status();
    let mut hashes = BTreeMap::new();
    if let Some(Value::Array(subs)) = rec.get("subsystems") {
        for s in subs {
            if let (Some(id), Some(h)) = (s.get_str("id"), s.get_str("observed_sha256")) {
                if !h.is_empty() {
                    hashes.insert(id.to_string(), Value::String(h.to_string()));
                }
            }
        }
    }
    let state = obj(vec![
        ("last_import_epoch", Value::Number(ts as f64)),
        ("backup_dir", Value::String(bdir.display().to_string())),
        ("hashes", Value::Object(hashes)),
    ]);
    atomic_write_file(Path::new(ASCE_STATE_FILE), state.to_json_string().as_bytes(), Some(0o640))
        .map_err(|e| format!("save asce state failed: {e}"))?;

    Ok(obj(vec![
        ("status", Value::String("imported_no_service_restart".into())),
        ("backup_dir", Value::String(bdir.display().to_string())),
        ("reconciliation", reconcile_status()),
    ]))
}

/// Complete live runtime snapshot for Dashboard, Interfaces, DHCP, Devices, and Lab Monitor.
pub fn runtime_snapshot(nft_summary: Option<Value>) -> Value {
    let ifaces = collect_interfaces();
    let routes = collect_routes();
    let dhcp = collect_dhcp_runtime();
    let devices = collect_devices();
    let services = collect_services_health();
    let chrony = collect_chrony();
    let system = collect_system();
    let lab = crate::lab_monitor::overview_json();
    let rec = reconcile_status();

    let active_svcs = services.iter().filter(|s| s.get_bool("active").unwrap_or(false)).count();
    let total_svcs = services.len();

    obj(vec![
        ("timestamp_epoch", Value::Number(now_epoch() as f64)),
        ("source", Value::String("asce_live_runtime".into())),
        ("system", system),
        ("interfaces", Value::Array(ifaces)),
        ("routes", Value::Array(routes)),
        ("dhcpv4", dhcp),
        ("devices", devices),
        ("services", Value::Array(services)),
        ("services_active", Value::Number(active_svcs as f64)),
        ("services_total", Value::Number(total_svcs as f64)),
        ("chrony", chrony),
        ("nftables", nft_summary.unwrap_or_else(|| obj(vec![("status", Value::String("UNKNOWN".into()))]))),
        ("reconciliation", rec),
        ("lab_monitor", lab),
    ])
}


/// Discovers all actual DNS listeners, active client-facing resolver, proxy, and upstream resolv.conf.
pub fn collect_dns_path() -> Value {
    let mut listeners = Vec::new();
    if let Some(raw) = cmd_out("ss", &["-lntup"]) {
        for ln in raw.lines() {
            if ln.contains(":53 ") || ln.contains(":5335") || ln.contains(":5353") || ln.contains(":853") {
                let parts: Vec<&str> = ln.split_whitespace().collect();
                if parts.len() >= 5 {
                    let proto = parts[0].to_string();
                    let local = parts[4].to_string();
                    let proc_info = parts.last().copied().unwrap_or("").to_string();
                    let role = if local.contains(":53") && !local.starts_with("127.") && !local.starts_with("[::1]") {
                        "ACTIVE_CLIENT_RESOLVER"
                    } else if local.contains(":5353") {
                        "INTERNAL_DNS_PROXY"
                    } else if local.contains(":5335") {
                        "RECURSIVE_OR_STANDBY"
                    } else {
                        "LOOPBACK_LISTENER"
                    };
                    listeners.push(obj(vec![
                        ("proto", Value::String(proto)),
                        ("listen", Value::String(local)),
                        ("role", Value::String(role.into())),
                        ("process", Value::String(proc_info.chars().take(60).collect())),
                    ]));
                }
            }
        }
    }
    let upstreams: Vec<Value> = fs::read_to_string("/etc/resolv.conf")
        .ok()
        .map(|s| s.lines().filter_map(|ln| ln.trim().strip_prefix("nameserver ").map(|ip| Value::String(ip.trim().into()))).collect())
        .unwrap_or_default();
    let svc_state = |u: &str| cmd_out("systemctl", &["is-active", u]).map(|s| s.trim().to_string()).unwrap_or_else(|| "inactive".into());
    obj(vec![
        ("timestamp_epoch", Value::Number(now_epoch() as f64)),
        ("client_facing_resolver", Value::String(if svc_state("aegis-lab-dnsmasq") == "active" { "aegis-lab-dnsmasq (port 53)".into() } else if svc_state("unbound") == "active" { "unbound".into() } else { "UNKNOWN".into() })),
        ("services", obj(vec![
            ("aegis-lab-dnsmasq", Value::String(svc_state("aegis-lab-dnsmasq"))),
            ("aegis-dns-proxy", Value::String(svc_state("aegis-dns-proxy"))),
            ("unbound", Value::String(svc_state("unbound"))),
        ])),
        ("resolv_upstreams", Value::Array(upstreams)),
        ("listeners", Value::Array(listeners)),
    ])
}

/// Lists real active systemd timers for Task Center visibility.
pub fn collect_timers() -> Vec<Value> {
    let Some(raw) = cmd_out("systemctl", &["list-timers", "--all", "--output=json"]) else { return Vec::new(); };
    let Ok(Value::Array(arr)) = parse(&raw) else { return Vec::new(); };
    let mut out = Vec::new();
    for t in arr {
        out.push(obj(vec![
            ("unit", Value::String(t.get_str("unit").unwrap_or("").into())),
            ("activates", Value::String(t.get_str("activates").unwrap_or("").into())),
            ("next_usec", Value::Number(t.get_u64("next").unwrap_or(0) as f64)),
            ("last_usec", Value::Number(t.get_u64("last").unwrap_or(0) as f64)),
        ]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nft_snapshot_counters() {
        let sample = r#"{"nftables":[
          {"table":{"family":"inet","name":"aegis_wan_guard"}},
          {"rule":{"family":"inet","table":"aegis_wan_guard","chain":"input_wan","handle":4,"comment":"wan_drop_unsolicited","expr":[{"counter":{"packets":42,"bytes":4200}},{"drop":null}]}},
          {"rule":{"family":"inet","table":"aegis_mgmt","chain":"forward","handle":9,"comment":"lab_to_wan","expr":[{"counter":{"packets":100,"bytes":50000}},{"accept":null}]}}
        ]}"#;
        let out = parse_nft_snapshot_json(sample).unwrap();
        assert_eq!(out.get_u64("wan_drop_packets"), Some(42));
        assert_eq!(out.get_u64("lab_forwarded_packets"), Some(100));
        assert_eq!(out.get_u64("rule_count"), Some(2));
    }

    #[test]
    fn parses_conntrack_proc_bounded() {
        let sample = "ipv4 2 tcp 6 431990 ESTABLISHED src=10.200.10.102 dst=1.1.1.1 sport=51234 dport=443 packets=5 bytes=1200 src=1.1.1.1 dst=192.168.0.101 sport=443 dport=51234 packets=4 bytes=900 [ASSURED]\n";
        let out = parse_conntrack_proc(sample, "", 50);
        assert_eq!(out.get_u64("returned"), Some(1));
        assert_eq!(out.get_u64("total_matching"), Some(1));
    }
}
