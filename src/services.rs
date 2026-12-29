//! AEGIS Unified Service Management Framework & Core Network Services (Phase 17.3).
//! Real detection, config persistence, validation (`dnsmasq --test`, `unbound-checkconf`),
//! real lease/NTP parsing, conflict detection, and pure-Rust Wake-on-LAN.
//! Never executes arbitrary shell commands or fabricates running states.
#![forbid(unsafe_code)]

use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;
use std::process::Command;

pub const SERVICES_DIR: &str = "/var/lib/aegis/services";

fn has_bin(name: &str) -> Option<String> {
    Command::new("which").arg(name).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn svc_active(unit: &str) -> String {
    Command::new("systemctl").args(["is-active", unit]).output().ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn svc_enabled(unit: &str) -> String {
    Command::new("systemctl").args(["is-enabled", unit]).output().ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

pub fn catalog_json() -> Value {
    let defs: &[(&str, &str, &str, &str, &str, &str, bool, &str)] = &[
        ("nftables", "nftables Firewall Engine", "firewall", "nft", "nftables", "GPL-2.0", true, "Essential stateful IPv4/IPv6 packet filter and NAT"),
        ("dnsmasq", "DHCPv4 / DNS Forwarder (dnsmasq)", "dhcp_dns", "dnsmasq", "dnsmasq", "GPL-2.0", false, "DHCPv4/v6 server, relay, PXE and lightweight DNS forwarder"),
        ("kea-dhcp4", "ISC Kea DHCPv4", "dhcp", "kea-dhcp4", "kea-dhcp4-server", "MPL-2.0", false, "Enterprise DHCPv4 with HA lease sync (optional package)"),
        ("unbound", "Unbound DNS Resolver", "dns", "unbound", "unbound", "BSD-3-Clause", false, "Recursive validating DNSSEC/DoT resolver"),
        ("radvd", "IPv6 Router Advertisements (radvd)", "ipv6", "radvd", "radvd", "BSD", false, "SLAAC and DHCPv6 Router Advertisements daemon"),
        ("chrony", "NTP Server/Client (Chrony)", "time", "chronyd", "chrony", "GPL-2.0", true, "Time synchronization with NTS support"),
        ("nginx", "HTTPS Reverse Proxy (Nginx)", "proxy", "nginx", "nginx", "BSD-2-Clause", true, "Web Admin TLS proxy & optional reverse proxy"),
        ("haproxy", "HAProxy Reverse Proxy / LB", "proxy", "haproxy", "haproxy", "GPL-2.0", false, "L4/L7 reverse proxy and load balancer"),
        ("suricata", "Suricata IDS/IPS", "security", "suricata", "suricata", "GPL-2.0", false, "Signature IDS/IPS with EVE JSON alerts"),
        ("wireguard", "WireGuard VPN", "vpn", "wg", "wireguard", "GPL-2.0", false, "Kernel VPN tunnel management"),
        ("strongswan", "IPsec VPN (strongSwan)", "vpn", "swanctl", "strongswan-starter", "GPL-2.0", false, "IKEv2/IPsec site-to-site and remote access"),
        ("openvpn", "OpenVPN", "vpn", "openvpn", "openvpn", "GPL-2.0", false, "TLS-based VPN server and client"),
        ("frr", "Dynamic Routing (FRRouting)", "routing", "vtysh", "frr", "GPL-2.0", false, "BGP, OSPF and OSPFv3 dynamic routing suite"),
        ("freeradius", "FreeRADIUS", "auth", "freeradius", "freeradius", "GPL-2.0", false, "RADIUS AAA server for NAC/Captive Portal"),
        ("opennds", "Captive Portal (openNDS)", "portal", "opennds", "opennds", "GPL-2.0", false, "Splash/voucher guest network portal"),
        ("miniupnpd", "UPnP / NAT-PMP / PCP", "nat", "miniupnpd", "miniupnpd", "BSD-3-Clause", false, "Disabled by default; never enable on WAN"),
        ("avahi", "mDNS Reflector (Avahi)", "discovery", "avahi-daemon", "avahi-daemon", "LGPL-2.1", false, "Disabled by default; segmentation-aware reflection"),
        ("nut", "UPS Management (NUT)", "power", "upsd", "nut-server", "GPL-2.0", false, "Battery monitoring and graceful failover"),
        ("aegis-fw-agent", "AEGIS Privileged FW IPC", "core", "aegis-fw-agent", "aegis-fw-agent", "Proprietary", true, "UNIX socket nftables transaction daemon"),
        ("aegis-web", "AEGIS Web Admin", "core", "aegis", "aegis-web", "Proprietary", true, "Unprivileged control plane and Vue 3 UI"),
    ];
    let items: Vec<Value> = defs.iter().map(|(id, name, cat, bin, unit, lic, essential, desc)| {
        let bin_path = has_bin(bin);
        let installed = bin_path.is_some();
        let state = if installed { svc_active(unit) } else { "not-installed".into() };
        let enabled = if installed { svc_enabled(unit) } else { "not-installed".into() };
        obj(vec![
            ("id", Value::String((*id).into())),
            ("name", Value::String((*name).into())),
            ("category", Value::String((*cat).into())),
            ("binary", Value::String((*bin).into())),
            ("binary_path", Value::String(bin_path.unwrap_or_default())),
            ("unit", Value::String((*unit).into())),
            ("license", Value::String((*lic).into())),
            ("essential", Value::Bool(*essential)),
            ("installed", Value::Bool(installed)),
            ("state", Value::String(state)),
            ("enabled", Value::String(enabled)),
            ("description", Value::String((*desc).into())),
        ])
    }).collect();
    let installed_count = items.iter().filter(|x| x.get_bool("installed") == Some(true)).count();
    let running_count = items.iter().filter(|x| x.get_str("state") == Some("active")).count();
    obj(vec![
        ("total", Value::Number(items.len() as f64)),
        ("installed_count", Value::Number(installed_count as f64)),
        ("running_count", Value::Number(running_count as f64)),
        ("services", Value::Array(items)),
    ])
}

pub fn dependencies_json() -> Value {
    let unbound_up = svc_active("unbound") == "active";
    let dnsmasq_up = svc_active("dnsmasq") == "active";
    let nginx_up = svc_active("nginx") == "active";
    let haproxy_up = svc_active("haproxy") == "active";
    let dhcp_cfg = load_dhcpv4();
    let mut conflicts = Vec::new();
    if unbound_up && dnsmasq_up {
        conflicts.push(obj(vec![
            ("severity", Value::String("warning".into())),
            ("code", Value::String("dns_port_53_overlap".into())),
            ("message", Value::String("Both unbound and dnsmasq are active — verify separate bind addresses/ports (e.g. dnsmasq port=0 for DHCP-only).".into())),
        ]));
    }
    if nginx_up && haproxy_up {
        conflicts.push(obj(vec![
            ("severity", Value::String("warning".into())),
            ("code", Value::String("http_port_443_overlap".into())),
            ("message", Value::String("Both nginx and haproxy are active — ensure Web Admin 10.120.1.104:443 does not collide.".into())),
        ]));
    }
    if dhcp_cfg.get_bool("enabled") == Some(true) && validate_dhcpv4_config(&dhcp_cfg).is_err() {
        conflicts.push(obj(vec![
            ("severity", Value::String("critical".into())),
            ("code", Value::String("dhcp_on_wan".into())),
            ("message", Value::String("DHCPv4 configuration does not match an allowed network assignment or valid scope.".into())),
        ]));
    }
    obj(vec![
        ("conflict_count", Value::Number(conflicts.len() as f64)),
        ("conflicts", Value::Array(conflicts)),
    ])
}

// ---------- DHCPv4 (dnsmasq / Kea adapter) ----------
const INSTALLER_SUMMARY: &str = "/etc/aegis/installer-summary.json";
const NETWORK_CONFIG: &str = "/var/lib/aegis/config.json";

fn read_json(path: &str) -> Value {
    fs::read_to_string(path).ok().and_then(|r| json::parse(&r).ok()).unwrap_or(Value::Null)
}

/// Explicit network assignments supersede installation roles. No Linux device name implies WAN.
pub fn canonical_interface_role(role: &str) -> String {
    match role.trim().to_ascii_uppercase().as_str() {
        "MANAGER" | "MANAGEMENT" | "MGMT" => "MGMT".into(),
        "LAN_LAB" => "LAN".into(),
        other => other.into(),
    }
}

fn dhcp_interfaces_from(config: &Value, install: &Value) -> Vec<Value> {
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    for key in ["interface_configs", "vlans", "bridges", "bonds"] {
        if let Some(arr) = config.get(key).and_then(Value::as_array) {
            for v in arr {
                if let Some(n) = v.get_str("name").filter(|n| crate::policy::validate_interface_name(n).is_ok()) {
                    if !seen.insert(n.to_string()) { continue; }
                    let role = v.get_str("role").unwrap_or(if key == "vlans" {"VLAN"} else {"OTHER"});
                    let cidr = v.get("ipv4_addresses").and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_str)
                        .or_else(|| v.get_str("ipv4_cidr")).unwrap_or("");
                    items.push(obj(vec![
                        ("name", Value::String(n.into())),
                        ("role", Value::String(canonical_interface_role(role))),
                        ("enabled", Value::Bool(v.get_bool("enabled").unwrap_or(true))),
                        ("cidr", Value::String(cidr.into())),
                    ]));
                }
            }
        }
    }
    // Explicit roles override zone and installer data; never infer a role from a NIC name.
    if let Some(zones) = config.get("zones").and_then(Value::as_array) {
        for z in zones {
            if let Some(names) = z.get("interfaces").and_then(Value::as_array) {
                for n in names.iter().filter_map(Value::as_str).filter(|n| crate::policy::validate_interface_name(n).is_ok()) {
                    if seen.insert(n.to_string()) {
                        items.push(obj(vec![("name", Value::String(n.into())), ("role", Value::String(canonical_interface_role(z.get_str("name").unwrap_or("OTHER")))), ("enabled", Value::Bool(true)), ("cidr", Value::String(String::new()))]));
                    }
                }
            }
        }
    }
    for (field, role, cidr) in [("lan_interface", "LAN", "lan_cidr"), ("wan_interface", "WAN", "wan_cidr"), ("management_interface", "MGMT", "management_cidr")] {
        if let Some(n) = install.get_str(field).filter(|n| !n.is_empty() && crate::policy::validate_interface_name(n).is_ok()) {
            if seen.insert(n.to_string()) {
                items.push(obj(vec![("name", Value::String(n.into())), ("role", Value::String(role.into())), ("enabled", Value::Bool(true)), ("cidr", Value::String(install.get_str(cidr).unwrap_or("").into()))]));
            }
        }
    }
    items
}

pub fn dhcp_interfaces() -> Vec<Value> {
    dhcp_interfaces_from(&read_json(NETWORK_CONFIG), &read_json(INSTALLER_SUMMARY))
}

fn allowed_dhcp_interface(interfaces: &[Value], iface: &str) -> bool {
    let mut matches = interfaces.iter().filter(|v| v.get_str("name") == Some(iface)).peekable();
    matches.peek().is_some() && matches.all(|v| v.get_bool("enabled") == Some(true) && matches!(v.get_str("role"), Some("LAN" | "DMZ" | "MGMT" | "VLAN")))
}

fn ipv4_network(cidr: &str) -> Option<(u32, u32, u32)> {
    let (a, p) = cidr.split_once('/')?;
    let ip = u32::from(a.parse::<Ipv4Addr>().ok()?);
    let prefix = p.parse::<u32>().ok()?;
    if prefix > 30 { return None; }
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32-prefix) };
    Some((ip & mask, ip | !mask, ip))
}

fn dhcp_defaults(install: &Value, interfaces: &[Value]) -> Value {
    let lan = interfaces.iter().find(|i| i.get_str("name") == install.get_str("lan_interface") && allowed_dhcp_interface(interfaces, i.get_str("name").unwrap_or("")))
        .or_else(|| interfaces.iter().find(|i| i.get_str("role") == Some("LAN") && allowed_dhcp_interface(interfaces, i.get_str("name").unwrap_or(""))));
    let interface = lan.and_then(|i| i.get_str("name")).unwrap_or("");
    let cidr = lan.and_then(|i| i.get_str("cidr")).unwrap_or("");
    let (subnet, gateway) = ipv4_network(cidr).map(|(n,_,ip)| (format!("{}/{}", Ipv4Addr::from(n), cidr.split_once('/').unwrap().1), Ipv4Addr::from(ip).to_string())).unwrap_or_default();
    let same_lan = Some(interface) == install.get_str("lan_interface") && Some(cidr) == install.get_str("lan_cidr");
    let range = |k: &str| if same_lan { install.get_str(k).unwrap_or("") } else { "" };
    let mut cfg = obj(vec![
        ("enabled", Value::Bool(same_lan && install.get_bool("dhcp_enabled") == Some(true))),
        ("engine", Value::String("dnsmasq".into())), ("interface", Value::String(interface.into())),
        ("subnet", Value::String(subnet)), ("pool_start", Value::String(range("dhcp_start").into())),
        ("pool_end", Value::String(range("dhcp_end").into())), ("gateway", Value::String(gateway.clone())),
        ("dns_servers", Value::String(gateway)), ("domain", Value::String("lan.local".into())),
        ("lease_time", Value::String("12h".into())), ("max_lease_time", Value::String("24h".into())),
        ("ntp_server", Value::String(String::new())), ("pxe_filename", Value::String(String::new())),
        ("tftp_server", Value::String(String::new())), ("reservations", Value::Array(Vec::new())),
        ("provenance", Value::String("network_assignment".into())),
    ]);
    if cfg.get_bool("enabled") == Some(true) && validate_dhcp_scope(&cfg, interfaces).is_err() {
        if let Value::Object(ref mut m) = cfg {
            m.insert("enabled".into(), Value::Bool(false));
            m.insert("configuration_required".into(), Value::Bool(true));
        }
    }
    cfg
}

/// Migrate only the exact old generated default; never overwrite a configured scope.
fn is_legacy_dhcp_default(v: &Value) -> bool {
    v.get_bool("enabled") == Some(false) && v.get_str("interface") == Some("ens19")
        && v.get_str("subnet") == Some("10.120.1.0/24")
        && v.get_str("pool_start") == Some("10.120.1.150") && v.get_str("pool_end") == Some("10.120.1.220")
        && v.get_str("gateway") == Some("10.120.1.1") && v.get_str("dns_servers") == Some("10.120.1.104")
        && v.get("reservations").and_then(Value::as_array).map(|a| a.is_empty()).unwrap_or(true)
}

pub fn load_dhcpv4() -> Value {
    let install = read_json(INSTALLER_SUMMARY);
    let interfaces = dhcp_interfaces();
    let p = Path::new(SERVICES_DIR).join("dhcpv4.json");
    if let Ok(raw) = fs::read_to_string(&p) {
        if let Ok(v) = json::parse(&raw) {
            if !is_legacy_dhcp_default(&v) || install.get_str("lan_interface").is_none() { return v; }
        }
    }
    let mut defaults = dhcp_defaults(&install, &interfaces);
    // Older installers may have written the native service file but omitted its pool from the summary.
    // Recover only the configured LAN's observed scope; never manufacture one or start a service here.
    if defaults.get_bool("configuration_required") == Some(true) {
        let observed = crate::asce::collect_dhcp_runtime();
        if observed.get_str("interface") == defaults.get_str("interface") {
            if let Some(mut map) = defaults.as_object().cloned() {
                for key in ["pool_start", "pool_end", "gateway", "dns_servers", "domain", "lease_time"] {
                    if let Some(value) = observed.get_str(key).filter(|s| !s.is_empty()) {
                        map.insert(key.into(), Value::String(value.into()));
                    }
                }
                map.insert("enabled".into(), Value::Bool(true));
                map.remove("configuration_required");
                map.insert("provenance".into(), Value::String("installer_native_service".into()));
                let recovered = Value::Object(map);
                if validate_dhcpv4_input(&recovered).is_ok() && validate_dhcp_scope(&recovered,&interfaces).is_ok() { defaults = recovered; }
            }
        }
    }
    defaults
}

fn validate_dhcp_scope(v: &Value, interfaces: &[Value]) -> Result<(), String> {
    let iface = v.get_str("interface").unwrap_or("");
    if v.get_bool("enabled") != Some(true) { return Ok(()); }
    if !allowed_dhcp_interface(interfaces, iface) {
        return Err("DHCPv4 requires an enabled LAN, DMZ or management interface; WAN and unassigned interfaces are prohibited".into());
    }
    let (net, broadcast, _) = ipv4_network(v.get_str("subnet").unwrap_or("")).ok_or("Invalid DHCP subnet CIDR")?;
    let parse = |k: &str| v.get_str(k).unwrap_or("").parse::<Ipv4Addr>().map(u32::from).map_err(|_| format!("Invalid {k} IPv4"));
    let (start, end, gw) = (parse("pool_start")?, parse("pool_end")?, parse("gateway")?);
    if !(net < start && start <= end && end < broadcast && net < gw && gw < broadcast && !(start <= gw && gw <= end)) {
        return Err("DHCP range and gateway must belong to the subnet; range must exclude network, broadcast and gateway".into());
    }
    if let Some(cidr) = interfaces.iter().find(|i| i.get_str("name") == Some(iface)).and_then(|i| i.get_str("cidr")).filter(|s| !s.is_empty()) {
        let (assigned_net, assigned_broadcast, assigned_ip) = ipv4_network(cidr).ok_or("Invalid assigned LAN IPv4")?;
        if (net, broadcast) != (assigned_net, assigned_broadcast) || (start <= assigned_ip && assigned_ip <= end) {
            return Err("DHCP subnet must match the assigned interface; pool must exclude its IP".into());
        }
    }
    Ok(())
}

pub fn dhcp_scopes(cfg: &Value) -> Vec<&Value> {
    match cfg.get("scopes").and_then(Value::as_array) {
        Some(scopes) => scopes.iter().collect(),
        None => vec![cfg],
    }
}

fn validate_dhcp_scopes(v: &Value, interfaces: &[Value]) -> Result<(), String> {
    let scopes = dhcp_scopes(v);
    if v.get("scopes").and_then(Value::as_array).is_none() { return Err("scopes must be an array".into()); }
    if scopes.len() > 128 { return Err("Too many DHCP scopes".into()); }
    let mut names = BTreeSet::new();
    let mut networks: Vec<(u32,u32)> = Vec::new();
    for scope in scopes {
        validate_dhcpv4_input(scope)?;
        if let Some(pxe) = scope.get_str("pxe_filename") {
            if !pxe.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b,b'.'|b'/'|b'_'|b'-')) { return Err("Invalid PXE filename".into()); }
        }
        let name = scope.get_str("interface").unwrap_or("");
        crate::policy::validate_interface_name(name).map_err(|_| "Invalid DHCP interface")?;
        if !names.insert(name) { return Err("Each interface must have one DHCP scope".into()); }
        validate_dhcp_scope(scope, interfaces)?;
        if scope.get_bool("enabled") != Some(true) { continue; }
        if scope.get_bool("dns_enabled") == Some(true) && v.get("scopes").is_some() {
            return Err("Multi-interface DHCP uses the separate DNS Shield resolver; disable the legacy dnsmasq DNS listener before migration".into());
        }
        let assigned = interfaces.iter().find(|i| i.get_str("name") == Some(name)).and_then(|i| i.get_str("cidr")).and_then(ipv4_network).ok_or("DHCP requires a configured static IPv4 subnet")?;
        let (net,bcast,_) = ipv4_network(scope.get_str("subnet").unwrap_or("")).ok_or("Invalid DHCP subnet")?;
        if networks.iter().any(|(n,b)| net <= *b && *n <= bcast) { return Err("Enabled DHCP scopes must not overlap".into()); }
        networks.push((net,bcast));
        let mut macs = BTreeSet::new();
        let mut ips = BTreeSet::new();
        if let Some(arr) = scope.get("reservations").and_then(Value::as_array) {
            for r in arr {
                let mac = r.get_str("mac").unwrap_or("");
                let ip = r.get_str("ip").unwrap_or("").parse::<Ipv4Addr>().map(u32::from).map_err(|_| "Invalid DHCP reservation IP")?;
                let host = r.get_str("hostname").unwrap_or("");
                if mac.split(':').count()!=6 || !mac.split(':').all(|p| p.len()==2 && p.bytes().all(|b| b.is_ascii_hexdigit())) ||
                   !macs.insert(mac.to_ascii_lowercase()) || !ips.insert(ip) || ip <= net || ip >= bcast || ip == assigned.2 ||
                   Some(Ipv4Addr::from(ip).to_string().as_str()) == scope.get_str("gateway") ||
                   host.len()>253 || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    return Err("Invalid or conflicting DHCP reservation".into());
                }
            }
        }
    }
    Ok(())
}

pub fn validate_dhcpv4_config(v: &Value) -> Result<(), String> {
    if v.get("scopes").is_some() { validate_dhcp_scopes(v, &dhcp_interfaces()) }
    else { validate_dhcpv4_input(v)?; validate_dhcp_scope(v, &dhcp_interfaces()) }
}

pub fn validate_dhcpv4_input(v: &Value) -> Result<(), String> {
    for k in ["interface", "subnet", "gateway", "dns_servers", "domain", "lease_time", "max_lease_time", "ntp_server", "pxe_filename", "tftp_server", "pool_start", "pool_end"] {
        if let Some(s) = v.get_str(k) {
            if s.len() > 512 || s.chars().any(|c| c.is_control()) {
                return Err(format!("Invalid DHCP field {k}"));
            }
        }
    }
    for k in ["gateway", "ntp_server", "tftp_server"] {
        if let Some(s) = v.get_str(k).map(str::trim).filter(|s| !s.is_empty()) {
            if s.parse::<Ipv4Addr>().is_err() { return Err(format!("Invalid IPv4 in {k}")); }
        }
    }
    if let Some(s) = v.get_str("dns_servers").map(str::trim).filter(|s| !s.is_empty()) {
        if !s.split(',').all(|ip| ip.trim().parse::<Ipv4Addr>().is_ok()) {
            return Err("Invalid DNS server list".into());
        }
    }
    if let Some(s) = v.get_str("domain").map(str::trim).filter(|s| !s.is_empty()) {
        if !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')) {
            return Err("Invalid DHCP domain".into());
        }
    }
    for k in ["lease_time", "max_lease_time"] {
        if let Some(s) = v.get_str(k).map(str::trim).filter(|s| !s.is_empty()) {
            if s != "infinite" && !(s.len() <= 16 && s.bytes().enumerate().all(|(i,b)| b.is_ascii_digit() || (i == s.len()-1 && matches!(b,b's'|b'm'|b'h'|b'd'|b'w'))) && s.as_bytes()[0].is_ascii_digit()) {
                return Err(format!("Invalid {k}"));
            }
        }
    }
    Ok(())
}

pub fn save_dhcpv4(v: &Value) -> Result<Value, String> {
    validate_dhcpv4_config(v)?;
    if let Some(scopes) = v.get("scopes").and_then(Value::as_array) {
        // Keep legacy top-level fields for readers but make scopes authoritative.
        let mut map = scopes.iter().find(|s| s.get_bool("enabled") == Some(true)).or_else(|| scopes.first()).and_then(Value::as_object).cloned().unwrap_or_default();
        map.insert("enabled".into(), Value::Bool(scopes.iter().any(|s| s.get_bool("enabled") == Some(true))));
        map.insert("engine".into(), Value::String("dnsmasq".into()));
        map.insert("scopes".into(), Value::Array(scopes.to_vec()));
        let saved = Value::Object(map);
        atomic_write_file(&Path::new(SERVICES_DIR).join("dhcpv4.json"), saved.to_json_string().as_bytes(), Some(0o640)).map_err(|e| e.to_string())?;
        return Ok(saved);
    }
    if load_dhcpv4().get("scopes").is_some() { return Err("Multi-interface DHCP requires the scopes array; legacy write refused".into()); }
    let iface = v.get_str("interface").unwrap_or("").trim();
    if iface.is_empty() || !iface.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err("Invalid interface name".into());
    }
    let enabled = v.get_bool("enabled").unwrap_or(false);
    let start = v.get_str("pool_start").unwrap_or("").trim();
    let end = v.get_str("pool_end").unwrap_or("").trim();
    if !start.is_empty() || !end.is_empty() {
        let a = start.parse::<Ipv4Addr>().map_err(|_| "Invalid pool_start IPv4")?;
        let z = end.parse::<Ipv4Addr>().map_err(|_| "Invalid pool_end IPv4")?;
        if u32::from(a) > u32::from(z) { return Err("pool_start must be <= pool_end".into()); }
    }
    let mut seen_macs = BTreeSet::new();
    let mut clean_res = Vec::new();
    if let Some(Value::Array(arr)) = v.get("reservations") {
        for r in arr {
            let mac = r.get_str("mac").unwrap_or("").trim().to_ascii_lowercase();
            let ip_s = r.get_str("ip").unwrap_or("").trim();
            let host = r.get_str("hostname").unwrap_or("").trim();
            let _: Ipv4Addr = ip_s.parse().map_err(|_| format!("Invalid reservation IP: {ip_s}"))?;
            if mac.len() != 17 || !mac.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
                return Err(format!("Invalid MAC address: {mac}"));
            }
            if !seen_macs.insert(mac.clone()) {
                return Err(format!("Duplicate reservation MAC: {mac}"));
            }
            clean_res.push(obj(vec![
                ("mac", Value::String(mac)),
                ("ip", Value::String(ip_s.into())),
                ("hostname", Value::String(host.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect())),
            ]));
        }
    }
    let mut saved = obj(vec![
        ("enabled", Value::Bool(enabled)),
        ("engine", Value::String(v.get_str("engine").unwrap_or("dnsmasq").into())),
        ("interface", Value::String(iface.into())),
        ("subnet", Value::String(v.get_str("subnet").unwrap_or("").trim().into())),
        ("pool_start", Value::String(start.to_string())),
        ("pool_end", Value::String(end.to_string())),
        ("gateway", Value::String(v.get_str("gateway").unwrap_or("").trim().into())),
        ("dns_servers", Value::String(v.get_str("dns_servers").unwrap_or("").trim().into())),
        ("domain", Value::String(v.get_str("domain").unwrap_or("lan.local").trim().into())),
        ("lease_time", Value::String(v.get_str("lease_time").unwrap_or("12h").trim().into())),
        ("max_lease_time", Value::String(v.get_str("max_lease_time").unwrap_or("24h").trim().into())),
        ("ntp_server", Value::String(v.get_str("ntp_server").unwrap_or("").trim().into())),
        ("pxe_filename", Value::String(v.get_str("pxe_filename").unwrap_or("").trim().into())),
        ("tftp_server", Value::String(v.get_str("tftp_server").unwrap_or("").trim().into())),
        ("reservations", Value::Array(clean_res)),
    ]);
    if let Value::Object(ref mut map) = saved {
        for k in ["dns_enabled", "unbound_forwarding", "mtu"] {
            if let Some(value) = v.get(k) { map.insert(k.into(), value.clone()); }
        }
    }
    atomic_write_file(&Path::new(SERVICES_DIR).join("dhcpv4.json"), saved.to_json_string().as_bytes(), Some(0o640))
        .map_err(|e| e.to_string())?;
    Ok(saved)
}

pub fn render_dnsmasq_dhcp(cfg: &Value) -> String {
    if cfg.get("scopes").is_some() {
        let mut out = String::from("# Generated by AEGIS Service Manager: per-interface DHCP scopes\nport=0\nbind-interfaces\ndhcp-authoritative\ndhcp-leasefile=/var/lib/misc/dnsmasq.leases\n");
        for (idx, scope) in dhcp_scopes(cfg).iter().enumerate().filter(|(_, s)| s.get_bool("enabled") == Some(true)) {
            let iface = scope.get_str("interface").unwrap_or("");
            let Some((n,b,_)) = ipv4_network(scope.get_str("subnet").unwrap_or("")) else { continue; };
            let tag = format!("aegis_scope_{idx}");
            let mask = Ipv4Addr::from(!(n^b));
            let start = scope.get_str("pool_start").unwrap_or("");
            let end = scope.get_str("pool_end").unwrap_or("");
            let lease = scope.get_str("lease_time").filter(|s| !s.is_empty()).unwrap_or("12h");
            out.push_str(&format!("interface={iface}\ndhcp-range=tag:{iface},set:{tag},{start},{end},{mask},{lease}\n"));
            for (key,opt) in [("gateway","router"),("dns_servers","dns-server"),("domain","domain-name"),("ntp_server","ntp-server")] {
                if let Some(value) = scope.get_str(key).filter(|s| !s.is_empty()) {
                    out.push_str(&format!("dhcp-option=tag:{tag},option:{opt},{value}\n"));
                }
            }
            if let Some(pxe) = scope.get_str("pxe_filename").filter(|s| !s.is_empty()) {
                let tftp = scope.get_str("tftp_server").unwrap_or("");
                out.push_str(&format!("dhcp-boot=tag:{tag},{pxe},,{tftp}\n"));
            }
            if let Some(mtu) = scope.get_u64("mtu").filter(|m| (576..=9000).contains(m)) { out.push_str(&format!("dhcp-option=tag:{tag},option:mtu,{mtu}\n")); }
            if let Some(arr) = scope.get("reservations").and_then(Value::as_array) {
                for r in arr {
                    let mac = r.get_str("mac").unwrap_or("");
                    let ip = r.get_str("ip").unwrap_or("");
                    let host = r.get_str("hostname").unwrap_or("");
                    if host.is_empty() { out.push_str(&format!("dhcp-host=tag:{iface},{mac},{ip}\n")); }
                    else { out.push_str(&format!("dhcp-host=tag:{iface},{mac},{host},{ip}\n")); }
                }
            }
        }
        return out;
    }
    let iface = cfg.get_str("interface").unwrap_or("");
    let s = cfg.get_str("pool_start").unwrap_or("");
    let e = cfg.get_str("pool_end").unwrap_or("");
    let lt = cfg.get_str("lease_time").filter(|v| !v.trim().is_empty()).unwrap_or("12h");
    let gw = cfg.get_str("gateway").unwrap_or("");
    let dns = cfg.get_str("dns_servers").unwrap_or("");
    let dom = cfg.get_str("domain").unwrap_or("lan.local");
    let ntp = cfg.get_str("ntp_server").unwrap_or("");
    let mtu = cfg.get_u64("mtu").unwrap_or(0);
    let dns_enabled = cfg.get_bool("dns_enabled").unwrap_or(false);
    let range = ipv4_network(cfg.get_str("subnet").unwrap_or("")).map(|(n,b,_)| format!("{s},{e},{},{lt}", Ipv4Addr::from(!(n^b)))).unwrap_or_else(|| format!("{s},{e},{lt}"));
    let mut out = format!(
        "# Generated by AEGIS Service Manager\n\
         interface={iface}\n\
         bind-interfaces\n\
         dhcp-authoritative\n\
         domain={dom}\n\
         dhcp-range={range}\n\
         dhcp-leasefile=/var/lib/misc/dnsmasq.leases\n"
    );
    if cfg.get_bool("enabled") != Some(true) || iface.is_empty() || s.is_empty() || e.is_empty() { return "# DHCPv4 disabled or unconfigured\nport=0\n".into(); }
    for i in dhcp_interfaces().iter().filter(|i| matches!(i.get_str("role"), Some("WAN" | "WAN2"))) {
        if let Some(n) = i.get_str("name").filter(|n| *n != iface) { out.push_str(&format!("except-interface={n}\n")); }
    }
    if dns_enabled {
        let listen_ip = gw;
        let use_unbound = cfg.get_bool("unbound_forwarding").unwrap_or(false);
        if use_unbound {
            out.push_str(&format!("listen-address={listen_ip}\nexpand-hosts\nlocal=/{dom}/\nserver=127.0.0.1#5335\nno-resolv\n"));
        } else {
            out.push_str(&format!("listen-address={listen_ip}\nexpand-hosts\nlocal=/{dom}/\nserver=192.168.0.1\nserver=1.1.1.1\nno-resolv\n"));
        }
        if std::path::Path::new(crate::dns_shield::DNSMASQ_SHIELD_CONF).exists() {
            out.push_str(&format!("conf-file={}\n", crate::dns_shield::DNSMASQ_SHIELD_CONF));
        }
    } else {
        out.push_str("port=0\n");
    }
    if !gw.is_empty() { out.push_str(&format!("dhcp-option=option:router,{gw}\n")); }
    if !dns.is_empty() { out.push_str(&format!("dhcp-option=option:dns-server,{dns}\n")); }
    if !dom.is_empty() { out.push_str(&format!("dhcp-option=option:domain-name,{dom}\n")); }
    if mtu >= 576 && mtu <= 9000 { out.push_str(&format!("dhcp-option=option:mtu,{mtu}\n")); }
    if !ntp.is_empty() { out.push_str(&format!("dhcp-option=option:ntp-server,{ntp}\n")); }
    if let Some(Value::Array(arr)) = cfg.get("reservations") {
        for r in arr {
            let mac = r.get_str("mac").unwrap_or("");
            let ip = r.get_str("ip").unwrap_or("");
            let host = r.get_str("hostname").unwrap_or("");
            if !mac.is_empty() && !ip.is_empty() {
                if host.is_empty() {
                    out.push_str(&format!("dhcp-host={mac},{ip}\n"));
                } else {
                    out.push_str(&format!("dhcp-host={mac},{host},{ip}\n"));
                }
            }
        }
    }
    out
}

pub fn dhcp_subnet_matches(scope: &Value, cidr: &str) -> bool {
    match (ipv4_network(scope.get_str("subnet").unwrap_or("")),ipv4_network(cidr)) {
        (Some((a,b,_)),Some((c,d,ip))) => a==c && b==d && scope.get_str("pool_start").and_then(|s| s.parse::<Ipv4Addr>().ok()).map(u32::from).zip(scope.get_str("pool_end").and_then(|s| s.parse::<Ipv4Addr>().ok()).map(u32::from)).map(|(start,end)| ip<start || ip>end).unwrap_or(false),
        _ => false,
    }
}

pub fn dhcp_scope_for_ip<'a>(cfg: &'a Value, ip: &str) -> Option<&'a str> {
    let addr = u32::from(ip.parse::<Ipv4Addr>().ok()?);
    dhcp_scopes(cfg).into_iter().filter(|s| s.get_bool("enabled") == Some(true)).find(|s| {
        ipv4_network(s.get_str("subnet").unwrap_or("")).map(|(n,b,_)| n < addr && addr < b).unwrap_or(false)
    }).and_then(|s| s.get_str("interface"))
}

pub fn validate_dnsmasq_cfg(cfg_text: &str) -> Value {
    if has_bin("dnsmasq").is_none() {
        return obj(vec![("valid", Value::Bool(false)), ("tool", Value::String("dnsmasq".into())), ("message", Value::String("dnsmasq binary not installed".into()))]);
    }
    let tmp = Path::new("/tmp/aegis_dnsmasq_test.conf");
    if let Err(e) = fs::write(tmp, cfg_text) {
        return obj(vec![("valid", Value::Bool(false)), ("message", Value::String(e.to_string()))]);
    }
    let out = Command::new("dnsmasq").args(["--test", "-C"]).arg(tmp).output();
    let _ = fs::remove_file(tmp);
    match out {
        Ok(o) => obj(vec![
            ("valid", Value::Bool(o.status.success())),
            ("tool", Value::String("dnsmasq --test".into())),
            ("message", Value::String(String::from_utf8_lossy(if o.status.success() { &o.stderr } else { &o.stderr }).trim().to_string())),
        ]),
        Err(e) => obj(vec![("valid", Value::Bool(false)), ("message", Value::String(e.to_string()))]),
    }
}

pub fn read_dhcp_leases() -> Vec<Value> {
    let mut rows = Vec::new();
    for path in ["/var/lib/misc/dnsmasq.leases", "/var/lib/dnsmasq/dnsmasq.leases"] {
        if let Ok(raw) = fs::read_to_string(path) {
            for line in raw.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    rows.push(obj(vec![
                        ("expires_epoch", Value::Number(parts[0].parse::<u64>().unwrap_or(0) as f64)),
                        ("mac", Value::String(parts[1].into())),
                        ("ip", Value::String(parts[2].into())),
                        ("hostname", Value::String(if parts[3] == "*" { "".into() } else { parts[3].into() })),
                    ]));
                }
            }
            if !rows.is_empty() { break; }
        }
    }
    rows
}

// ---------- DHCPv6 & Router Advertisements ----------
pub fn load_dhcpv6_ra() -> Value {
    let p = Path::new(SERVICES_DIR).join("dhcpv6_ra.json");
    fs::read_to_string(&p).ok().and_then(|r| json::parse(&r).ok()).unwrap_or_else(|| obj(vec![
        ("ra_mode", Value::String("disabled".into())),
        ("interface", Value::String("ens19".into())),
        ("prefix", Value::String("fd00:120:1::/64".into())),
        ("router_lifetime_secs", Value::Number(1800.0)),
        ("managed_flag", Value::Bool(false)),
        ("other_flag", Value::Bool(false)),
        ("rdnss", Value::String("".into())),
        ("dnssl", Value::String("".into())),
        ("dhcpv6_enabled", Value::Bool(false)),
        ("dhcpv6_pool_start", Value::String("fd00:120:1::100".into())),
        ("dhcpv6_pool_end", Value::String("fd00:120:1::200".into())),
    ]))
}


pub fn render_radvd_conf(cfg: &Value) -> String {
    let mode = cfg.get_str("ra_mode").unwrap_or("disabled");
    let iface = cfg.get_str("interface").unwrap_or("ens19").trim();
    let safe_iface = if iface.is_empty() || iface == "ens18" { "ens19" } else { iface };
    if mode == "disabled" || iface == "ens18" {
        return format!(
            "# AEGIS radvd configuration (disabled - no Router Advertisements sent)\ninterface {safe_iface} {{\n  AdvSendAdvert off;\n}};\n"
        );
    }
    let prefix = cfg.get_str("prefix").unwrap_or("fd00:120:1::/64").trim();
    let lifetime = cfg.get_u64("router_lifetime_secs").unwrap_or(1800).clamp(0, 9000);
    let managed = if cfg.get_bool("managed_flag").unwrap_or(false) || mode == "stateful" { "on" } else { "off" };
    let other = if cfg.get_bool("other_flag").unwrap_or(false) || mode == "stateless" || mode == "assisted" { "on" } else { "off" };
    let mut extra = String::new();
    if let Some(rdnss) = cfg.get_str("rdnss").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        extra.push_str(&format!("    RDNSS {rdnss} {{ AdvRDNSSLifetime 300; }};\n"));
    }
    if let Some(dnssl) = cfg.get_str("dnssl").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        extra.push_str(&format!("    DNSSL {dnssl} {{ AdvDNSSLLifetime 300; }};\n"));
    }
    format!(
        "# Generated by AEGIS Service Manager (radvd)\n\
         interface {iface} {{\n\
           AdvSendAdvert on;\n\
           AdvDefaultLifetime {lifetime};\n\
           AdvManagedFlag {managed};\n\
           AdvOtherConfigFlag {other};\n\
           prefix {prefix} {{\n\
             AdvOnLink on;\n\
             AdvAutonomous on;\n\
             AdvValidLifetime 3600;\n\
             AdvPreferredLifetime 1800;\n\
           }};\n\
         {extra}}};\n"
    )
}

pub fn save_dhcpv6_ra(v: &Value) -> Result<Value, String> {
    let mode = v.get_str("ra_mode").unwrap_or("disabled");
    if !matches!(mode, "disabled" | "router_only" | "slaac" | "stateless" | "stateful" | "assisted") {
        return Err("Invalid ra_mode".into());
    }
    atomic_write_file(&Path::new(SERVICES_DIR).join("dhcpv6_ra.json"), v.to_json_string().as_bytes(), Some(0o640))
        .map_err(|e| e.to_string())?;
    Ok(v.clone())
}

// ---------- Unbound DNS Resolver ----------
pub fn load_unbound() -> Value {
    let p = Path::new(SERVICES_DIR).join("unbound.json");
    fs::read_to_string(&p).ok().and_then(|r| json::parse(&r).ok()).unwrap_or_else(|| obj(vec![
        ("enabled", Value::Bool(true)),
        ("mode", Value::String("forwarding".into())),
        ("listen_interface", Value::String("127.0.0.1".into())),
        ("port", Value::Number(5335.0)),
        ("dnssec", Value::Bool(true)),
        ("dot_enabled", Value::Bool(true)),
        ("prefetch", Value::Bool(true)),
        ("rebinding_protection", Value::Bool(true)),
        ("cache_max_mb", Value::Number(64.0)),
        ("upstreams", Value::String("1.1.1.2@853#security.cloudflare-dns.com,9.9.9.9@853#dns.quad9.net".into())),
        ("acls", Value::String("127.0.0.0/8 allow,10.120.1.0/24 allow".into())),
        ("host_overrides", Value::Array(Vec::new())),
        ("domain_overrides", Value::Array(Vec::new())),
    ]))
}

pub fn save_unbound(v: &Value) -> Result<Value, String> {
    atomic_write_file(&Path::new(SERVICES_DIR).join("unbound.json"), v.to_json_string().as_bytes(), Some(0o640))
        .map_err(|e| e.to_string())?;
    Ok(v.clone())
}

pub fn render_unbound_conf(cfg: &Value) -> String {
    let iface = cfg.get_str("listen_interface").unwrap_or("127.0.0.1");
    let port = cfg.get_u64("port").unwrap_or(5335);
    let dnssec = cfg.get_bool("dnssec").unwrap_or(true);
    let prefetch = cfg.get_bool("prefetch").unwrap_or(true);
    let rebind = cfg.get_bool("rebinding_protection").unwrap_or(true);
    let cache = cfg.get_u64("cache_max_mb").unwrap_or(64);
    let mut s = format!(
        "server:\n\
           interface: {iface}\n\
           port: {port}\n\
           do-ip4: yes\n\
           do-ip6: yes\n\
           do-udp: yes\n\
           do-tcp: yes\n\
           hide-identity: yes\n\
           hide-version: yes\n\
           prefetch: {}\n\
           msg-cache-size: {cache}m\n\
           rrset-cache-size: {}m\n",
        if prefetch { "yes" } else { "no" },
        cache * 2,
    );
    if rebind {
        s.push_str("  private-address: 10.0.0.0/8\n  private-address: 172.16.0.0/12\n  private-address: 192.168.0.0/16\n");
    }
    if !dnssec {
        s.push_str("  module-config: \"iterator\"\n");
    }
    for acl in cfg.get_str("acls").unwrap_or("").split(',') {
        let a = acl.trim();
        if !a.is_empty() { s.push_str(&format!("  access-control: {a}\n")); }
    }
    if let Some(Value::Array(arr)) = cfg.get("host_overrides") {
        for h in arr {
            let hn = h.get_str("host").unwrap_or("");
            let ip = h.get_str("ip").unwrap_or("");
            if !hn.is_empty() && !ip.is_empty() {
                s.push_str(&format!("  local-data: \"{hn}. IN A {ip}\"\n"));
            }
        }
    }
    if cfg.get_str("mode") == Some("forwarding") {
        let ups = cfg.get_str("upstreams").unwrap_or("");
        if !ups.is_empty() {
            s.push_str("forward-zone:\n  name: \".\"\n");
            if cfg.get_bool("dot_enabled").unwrap_or(true) {
                s.push_str("  forward-tls-upstream: yes\n");
            }
            for u in ups.split(',') {
                let uu = u.trim();
                if !uu.is_empty() { s.push_str(&format!("  forward-addr: {uu}\n")); }
            }
        }
    }
    s
}

pub fn validate_unbound_cfg(cfg_text: &str) -> Value {
    if has_bin("unbound-checkconf").is_none() {
        return obj(vec![("valid", Value::Bool(false)), ("tool", Value::String("unbound-checkconf".into())), ("message", Value::String("unbound-checkconf not installed".into()))]);
    }
    let tmp = Path::new("/tmp/aegis_unbound_test.conf");
    if let Err(e) = fs::write(tmp, cfg_text) {
        return obj(vec![("valid", Value::Bool(false)), ("message", Value::String(e.to_string()))]);
    }
    let out = Command::new("unbound-checkconf").arg(tmp).output();
    let _ = fs::remove_file(tmp);
    match out {
        Ok(o) => obj(vec![
            ("valid", Value::Bool(o.status.success())),
            ("tool", Value::String("unbound-checkconf".into())),
            ("message", Value::String(String::from_utf8_lossy(if o.status.success() { &o.stdout } else { &o.stderr }).trim().to_string())),
        ]),
        Err(e) => obj(vec![("valid", Value::Bool(false)), ("message", Value::String(e.to_string()))]),
    }
}

// ---------- NTP (Chrony) ----------
pub fn load_ntp() -> Value {
    let p = Path::new(SERVICES_DIR).join("ntp.json");
    fs::read_to_string(&p).ok().and_then(|r| json::parse(&r).ok()).unwrap_or_else(|| obj(vec![
        ("enabled", Value::Bool(true)),
        ("local_server", Value::Bool(false)),
        ("pools", Value::String("0.debian.pool.ntp.org,1.debian.pool.ntp.org".into())),
        ("allow_networks", Value::String("10.120.1.0/24".into())),
        ("nts_enabled", Value::Bool(false)),
    ]))
}

pub fn save_ntp(v: &Value) -> Result<Value, String> {
    atomic_write_file(&Path::new(SERVICES_DIR).join("ntp.json"), v.to_json_string().as_bytes(), Some(0o640))
        .map_err(|e| e.to_string())?;
    Ok(v.clone())
}


pub fn render_chrony_conf(cfg: &Value) -> String {
    let mut lines = vec![
        "# Generated by AEGIS Service Manager (chrony)".to_string(),
        "driftfile /var/lib/chrony/chrony.drift".to_string(),
        "makestep 1.0 3".to_string(),
        "rtcsync".to_string(),
    ];
    let pools = cfg.get_str("pools").unwrap_or("0.debian.pool.ntp.org,1.debian.pool.ntp.org");
    let nts = cfg.get_bool("nts_enabled").unwrap_or(false);
    for p in pools.split(',') {
        let s = p.trim();
        if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c)) {
            if nts {
                lines.push(format!("server {s} iburst nts"));
            } else {
                lines.push(format!("pool {s} iburst"));
            }
        }
    }
    if cfg.get_bool("local_server").unwrap_or(false) {
        let allows = cfg.get_str("allow_networks").unwrap_or("10.120.1.0/24");
        for net in allows.split(',') {
            let n = net.trim();
            if !n.is_empty() && !n.starts_with("0.0.0.0") && n.chars().all(|c| c.is_ascii_hexdigit() || ".:/".contains(c)) {
                lines.push(format!("allow {n}"));
            }
        }
    }
    lines.push("logdir /var/log/chrony".to_string());
    lines.join("\n") + "\n"
}

pub fn chrony_status() -> Value {
    let installed = has_bin("chronyd").is_some();
    let state = if installed { svc_active("chrony") } else { "not-installed".into() };
    let tracking = Command::new("chronyc").arg("tracking").output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let sources = Command::new("chronyc").args(["sources", "-n"]).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    obj(vec![
        ("installed", Value::Bool(installed)),
        ("service_state", Value::String(state)),
        ("tracking", Value::String(tracking)),
        ("sources", Value::String(sources)),
    ])
}

// ---------- Dynamic DNS ----------
pub fn load_ddns() -> Value {
    let p = Path::new(SERVICES_DIR).join("ddns.json");
    fs::read_to_string(&p).ok().and_then(|r| json::parse(&r).ok()).unwrap_or_else(|| obj(vec![
        ("enabled", Value::Bool(false)),
        ("provider", Value::String("cloudflare".into())),
        ("hostname", Value::String("".into())),
        ("interface", Value::String("ens18".into())),
        ("interval_secs", Value::Number(300.0)),
        ("ipv6", Value::Bool(false)),
    ]))
}

pub fn save_ddns(v: &Value) -> Result<Value, String> {
    atomic_write_file(&Path::new(SERVICES_DIR).join("ddns.json"), v.to_json_string().as_bytes(), Some(0o640))
        .map_err(|e| e.to_string())?;
    Ok(v.clone())
}

// ---------- Wake-on-LAN (Pure Rust Magic Packet — zero shell!) ----------
pub fn send_wol(mac_str: &str, broadcast_ip: &str) -> Result<(), String> {
    let parts: Vec<&str> = mac_str.trim().split(':').collect();
    if parts.len() != 6 {
        return Err("Invalid MAC format (expected AA:BB:CC:DD:EE:FF)".into());
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).map_err(|_| format!("Invalid MAC octet: {p}"))?;
    }
    let bcast: Ipv4Addr = broadcast_ip.trim().parse().map_err(|_| "Invalid broadcast IPv4")?;
    let mut pkt = [0xffu8; 102];
    for i in 0..16 {
        pkt[6 + i * 6..12 + i * 6].copy_from_slice(&mac);
    }
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;
    sock.send_to(&pkt, (bcast, 9)).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_scope_vlan_and_management_roles() {
        let config = json::parse(r#"{"interface_configs":[{"name":"lan0","role":"LAN","ipv4_addresses":["192.168.10.1/24"]},{"name":"mgmt0","role":"Manager","ipv4_addresses":["192.168.20.1/24"]},{"name":"wan0","role":"WAN","ipv4_addresses":["192.168.40.1/24"]}],"vlans":[{"name":"lan0.30","role":"VLAN","ipv4_cidr":"192.168.30.1/24"}]}"#).unwrap();
        let interfaces = dhcp_interfaces_from(&config,&Value::Null);
        assert!(allowed_dhcp_interface(&interfaces,"mgmt0"));
        assert!(allowed_dhcp_interface(&interfaces,"lan0.30"));
        assert!(!allowed_dhcp_interface(&interfaces,"wan0"));
        let cfg = json::parse(r#"{"scopes":[{"enabled":true,"interface":"lan0","subnet":"192.168.10.0/24","pool_start":"192.168.10.100","pool_end":"192.168.10.199","gateway":"192.168.10.1","dns_servers":"192.168.10.1"},{"enabled":true,"interface":"lan0.30","subnet":"192.168.30.0/24","pool_start":"192.168.30.100","pool_end":"192.168.30.199","gateway":"192.168.30.1","dns_servers":"192.168.30.1","reservations":[{"mac":"02:00:00:00:00:01","ip":"192.168.30.50","hostname":"qa"}]}]}"#).unwrap();
        assert!(validate_dhcp_scopes(&cfg,&interfaces).is_ok());
        let rendered=render_dnsmasq_dhcp(&cfg);
        assert!(rendered.contains("dhcp-range=tag:lan0,set:aegis_scope_0,192.168.10.100,192.168.10.199,255.255.255.0,12h"));
        assert!(rendered.contains("dhcp-option=tag:aegis_scope_1,option:router,192.168.30.1"));
        assert!(rendered.contains("dhcp-host=tag:lan0.30,02:00:00:00:00:01,qa,192.168.30.50"));
        assert_eq!(dhcp_scope_for_ip(&cfg,"192.168.30.102"),Some("lan0.30"));
        let bad=json::parse(&cfg.to_json_string().replace("lan0.30","wan0")).unwrap();
        assert!(validate_dhcp_scopes(&bad,&interfaces).is_err());
        let bad=json::parse(&cfg.to_json_string().replace("192.168.30.50","192.168.10.50")).unwrap();
        assert!(validate_dhcp_scopes(&bad,&interfaces).is_err());
        let bad=json::parse(&cfg.to_json_string().replace("lan0.30","lan0")).unwrap();
        assert!(validate_dhcp_scopes(&bad,&interfaces).is_err());
    }
    #[test]
    fn installer_lan_ens18_and_exact_scope_are_preserved() {
        let install = json::parse(r#"{"lan_interface":"ens18","lan_cidr":"192.168.42.1/24","wan_interface":"ens19","dhcp_enabled":true,"dhcp_start":"192.168.42.80","dhcp_end":"192.168.42.180"}"#).unwrap();
        let interfaces = dhcp_interfaces_from(&Value::Null, &install);
        let cfg = dhcp_defaults(&install, &interfaces);
        assert_eq!(cfg.get_bool("enabled"), Some(true));
        assert_eq!(cfg.get_str("interface"), Some("ens18"));
        assert_eq!(cfg.get_str("subnet"), Some("192.168.42.0/24"));
        assert_eq!(cfg.get_str("gateway"), Some("192.168.42.1"));
        assert_eq!(cfg.get_str("pool_start"), Some("192.168.42.80"));
        assert_eq!(cfg.get_str("pool_end"), Some("192.168.42.180"));
        assert!(validate_dhcp_scope(&cfg,&interfaces).is_ok());
        let txt = render_dnsmasq_dhcp(&cfg);
        assert!(txt.contains("interface=ens18\n"));
        assert!(!txt.contains("except-interface=ens18"));
        assert!(txt.contains("dhcp-range=192.168.42.80,192.168.42.180,255.255.255.0,12h"));
        let mut bad = cfg.as_object().unwrap().clone();
        bad.insert("interface".into(), Value::String("ens19".into()));
        assert!(validate_dhcp_scope(&Value::Object(bad),&interfaces).is_err());
        let cfg2 = json::parse(r#"{"interface_configs":[{"name":"enp4s0","role":"LAN","ipv4_addresses":["172.20.4.1/23"]},{"name":"ens18","role":"WAN"}]}"#).unwrap();
        let roles = dhcp_interfaces_from(&cfg2,&install);
        assert!(!allowed_dhcp_interface(&roles,"ens18"));
        assert!(allowed_dhcp_interface(&roles,"enp4s0"));
        let c = dhcp_defaults(&install,&roles);
        assert_eq!(c.get_str("interface"),Some("enp4s0"));
        assert_eq!(c.get_str("subnet"),Some("172.20.4.0/23"));
        assert_eq!(c.get_bool("enabled"),Some(false));
    }
    #[test]
    fn missing_legacy_pool_does_not_invent_addresses() {
        let install = json::parse(r#"{"lan_interface":"ens18","lan_cidr":"192.168.42.1/24","wan_interface":"ens19","dhcp_enabled":true}"#).unwrap();
        let cfg = dhcp_defaults(&install,&dhcp_interfaces_from(&Value::Null,&install));
        assert_eq!(cfg.get_bool("enabled"),Some(false));
        assert_eq!(cfg.get_bool("configuration_required"),Some(true));
        assert_eq!(cfg.get_str("pool_start"),Some(""));
        assert!(!render_dnsmasq_dhcp(&cfg).contains("dhcp-range"));
    }

    #[test]
    fn validates_dhcp_wan_guard_and_renders_configs() {
        let bad = obj(vec![
            ("enabled", Value::Bool(true)),
            ("interface", Value::String("ens18".into())),
            ("pool_start", Value::String("10.0.0.10".into())),
            ("pool_end", Value::String("10.0.0.20".into())),
        ]);
        assert!(save_dhcpv4(&bad).is_err());

        let ok = obj(vec![
            ("enabled", Value::Bool(true)),
            ("interface", Value::String("ens19".into())),
            ("pool_start", Value::String("10.120.1.150".into())),
            ("pool_end", Value::String("10.120.1.220".into())),
            ("gateway", Value::String("10.120.1.1".into())),
            ("dns_servers", Value::String("10.120.1.104".into())),
        ]);
        let txt = render_dnsmasq_dhcp(&ok);
        assert!(txt.contains("port=0"));
        assert!(!txt.contains("except-interface=ens19"));
        let injection = obj(vec![("domain", Value::String("qa.invalid\nconf-file=/tmp/bad".into()))]);
        assert!(validate_dhcpv4_input(&injection).is_err());
        assert!(validate_dhcpv4_input(&ok).is_ok());
        assert!(txt.contains("dhcp-range=10.120.1.150,10.120.1.220,12h"));

        let ub = render_unbound_conf(&load_unbound());
        assert!(ub.contains("forward-tls-upstream: yes"));
        assert!(ub.contains("hide-version: yes"));
        assert!(send_wol("bad-mac", "10.120.1.255").is_err());
    }
}
