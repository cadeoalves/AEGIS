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
    if dhcp_cfg.get_str("interface") == Some("ens18") && dhcp_cfg.get_bool("enabled") == Some(true) {
        conflicts.push(obj(vec![
            ("severity", Value::String("critical".into())),
            ("code", Value::String("dhcp_on_wan".into())),
            ("message", Value::String("DHCPv4 server must not be enabled on WAN interface ens18.".into())),
        ]));
    }
    obj(vec![
        ("conflict_count", Value::Number(conflicts.len() as f64)),
        ("conflicts", Value::Array(conflicts)),
    ])
}

// ---------- DHCPv4 (dnsmasq / Kea adapter) ----------
pub fn load_dhcpv4() -> Value {
    let p = Path::new(SERVICES_DIR).join("dhcpv4.json");
    fs::read_to_string(&p).ok().and_then(|r| json::parse(&r).ok()).unwrap_or_else(|| obj(vec![
        ("enabled", Value::Bool(false)),
        ("engine", Value::String("dnsmasq".into())),
        ("interface", Value::String("ens19".into())),
        ("subnet", Value::String("10.120.1.0/24".into())),
        ("pool_start", Value::String("10.120.1.150".into())),
        ("pool_end", Value::String("10.120.1.220".into())),
        ("gateway", Value::String("10.120.1.1".into())),
        ("dns_servers", Value::String("10.120.1.104".into())),
        ("domain", Value::String("lan.local".into())),
        ("lease_time", Value::String("12h".into())),
        ("max_lease_time", Value::String("24h".into())),
        ("ntp_server", Value::String("".into())),
        ("pxe_filename", Value::String("".into())),
        ("tftp_server", Value::String("".into())),
        ("reservations", Value::Array(Vec::new())),
    ]))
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
    validate_dhcpv4_input(v)?;
    let iface = v.get_str("interface").unwrap_or("").trim();
    if iface.is_empty() || !iface.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err("Invalid interface name".into());
    }
    let enabled = v.get_bool("enabled").unwrap_or(false);
    if enabled && (iface == "ens18" || iface.starts_with("wan")) {
        return Err("Refusing to enable DHCPv4 server on WAN interface".into());
    }
    let start: Ipv4Addr = v.get_str("pool_start").unwrap_or("").trim().parse().map_err(|_| "Invalid pool_start IPv4")?;
    let end: Ipv4Addr = v.get_str("pool_end").unwrap_or("").trim().parse().map_err(|_| "Invalid pool_end IPv4")?;
    if u32::from(start) > u32::from(end) {
        return Err("pool_start must be <= pool_end".into());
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
    let saved = obj(vec![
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
    atomic_write_file(&Path::new(SERVICES_DIR).join("dhcpv4.json"), saved.to_json_string().as_bytes(), Some(0o640))
        .map_err(|e| e.to_string())?;
    Ok(saved)
}

pub fn render_dnsmasq_dhcp(cfg: &Value) -> String {
    let iface = cfg.get_str("interface").unwrap_or("ens19");
    let s = cfg.get_str("pool_start").filter(|v| !v.trim().is_empty()).unwrap_or("10.200.10.100");
    let e = cfg.get_str("pool_end").filter(|v| !v.trim().is_empty()).unwrap_or("10.200.10.200");
    let lt = cfg.get_str("lease_time").filter(|v| !v.trim().is_empty()).unwrap_or("12h");
    let gw = cfg.get_str("gateway").unwrap_or("");
    let dns = cfg.get_str("dns_servers").unwrap_or("");
    let dom = cfg.get_str("domain").unwrap_or("lan.local");
    let ntp = cfg.get_str("ntp_server").unwrap_or("");
    let mtu = cfg.get_u64("mtu").unwrap_or(0);
    let dns_enabled = cfg.get_bool("dns_enabled").unwrap_or(iface == "ens20");
    let mut out = format!(
        "# Generated by AEGIS Service Manager\n\
         interface={iface}\n\
         except-interface=ens18\n\
         bind-interfaces\n\
         dhcp-authoritative\n\
         domain={dom}\n\
         dhcp-range={s},{e},{lt}\n\
         dhcp-leasefile=/var/lib/misc/dnsmasq.leases\n"
    );
    if dns_enabled {
        let listen_ip = if !gw.is_empty() { gw } else { "10.200.10.1" };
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
