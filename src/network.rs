//! Network discovery, zone/VLAN/bridge configuration and service config generators
//! (systemd-networkd, dnsmasq DHCP, Unbound DNS forwarding, chrony NTP).

use crate::json::{self, obj, Value};
use crate::policy::{parse_cidr_or_ip, validate_interface_name, validate_zone_name};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct DiscoveredInterface {
    pub name: String,
    pub mac: String,
    pub mtu: u32,
    pub operstate: String,
    pub carrier: bool,
    pub driver: String,
    pub speed_mbps: Option<u64>,
    pub duplex: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

impl DiscoveredInterface {
    pub fn to_json(&self) -> Value {
        let mut addrs = self.ipv4.clone();
        addrs.extend(self.ipv6.clone());
        obj(vec![
            ("name", Value::String(self.name.clone())),
            ("mac", Value::String(self.mac.clone())),
            ("mtu", Value::Number(self.mtu as f64)),
            ("operstate", Value::String(self.operstate.clone())),
            ("state", Value::String(self.operstate.clone())),
            ("carrier", Value::Bool(self.carrier)),
            ("driver", Value::String(self.driver.clone())),
            ("speed_mbps", self.speed_mbps.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
            ("duplex", Value::String(self.duplex.clone())),
            ("rx_bytes", Value::Number(self.rx_bytes as f64)),
            ("tx_bytes", Value::Number(self.tx_bytes as f64)),
            ("rx_errors", Value::Number(self.rx_errors as f64)),
            ("tx_errors", Value::Number(self.tx_errors as f64)),
            ("rx_dropped", Value::Number(self.rx_dropped as f64)),
            ("tx_dropped", Value::Number(self.tx_dropped as f64)),
            (
                "ipv4",
                Value::Array(self.ipv4.iter().map(|s| Value::String(s.clone())).collect()),
            ),
            (
                "ipv6",
                Value::Array(self.ipv6.iter().map(|s| Value::String(s.clone())).collect()),
            ),
            (
                "addresses",
                Value::Array(addrs.into_iter().map(Value::String).collect()),
            ),
        ])
    }
}

/// Read-only discovery of Linux network interfaces from `/sys/class/net` and `ip -j addr`.
pub fn discover_interfaces() -> Vec<DiscoveredInterface> {
    let mut addrs_by_if: std::collections::BTreeMap<String, (Vec<String>, Vec<String>)> =
        std::collections::BTreeMap::new();
    if let Ok(out) = Command::new("/usr/sbin/ip").args(["-j", "addr"]).output() {
        if out.status.success() {
            if let Ok(text) = String::from_utf8(out.stdout) {
                if let Ok(Value::Array(items)) = json::parse(&text) {
                    for item in items {
                        let Some(name) = item.get_str("ifname") else {
                            continue;
                        };
                        let mut v4 = Vec::new();
                        let mut v6 = Vec::new();
                        if let Some(infos) = item.get("addr_info").and_then(|v| v.as_array()) {
                            for info in infos {
                                if let (Some(local), Some(plen)) =
                                    (info.get_str("local"), info.get_u64("prefixlen"))
                                {
                                    match info.get_str("family") {
                                        Some("inet") => v4.push(format!("{local}/{plen}")),
                                        Some("inet6") => v6.push(format!("{local}/{plen}")),
                                        _ => {}
                                    }
                                }
                            }
                        }
                        addrs_by_if.insert(name.to_string(), (v4, v6));
                    }
                }
            }
        }
    }

    let mut result = Vec::new();
    let net_dir = Path::new("/sys/class/net");
    let Ok(entries) = fs::read_dir(net_dir) else {
        return result;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let base = entry.path();
        let read_trim = |rel: &str| {
            fs::read_to_string(base.join(rel))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let mac = read_trim("address");
        let mtu = read_trim("mtu").parse().unwrap_or(1500);
        let operstate = read_trim("operstate");
        let carrier = read_trim("carrier") == "1";
        let driver = fs::read_link(base.join("device/driver"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| if name == "lo" { "loopback".into() } else { "virtual".into() });
        let speed_mbps = read_trim("speed").parse::<i64>().ok().and_then(|v| if v > 0 { Some(v as u64) } else { None });
        let duplex = {
            let d = read_trim("duplex");
            if d.is_empty() { "unknown".into() } else { d }
        };
        let rx_bytes = read_trim("statistics/rx_bytes").parse().unwrap_or(0);
        let tx_bytes = read_trim("statistics/tx_bytes").parse().unwrap_or(0);
        let rx_errors = read_trim("statistics/rx_errors").parse().unwrap_or(0);
        let tx_errors = read_trim("statistics/tx_errors").parse().unwrap_or(0);
        let rx_dropped = read_trim("statistics/rx_dropped").parse().unwrap_or(0);
        let tx_dropped = read_trim("statistics/tx_dropped").parse().unwrap_or(0);
        let (ipv4, ipv6) = addrs_by_if.remove(&name).unwrap_or_default();
        result.push(DiscoveredInterface {
            name,
            mac,
            mtu,
            operstate,
            carrier,
            driver,
            speed_mbps,
            duplex,
            rx_bytes,
            tx_bytes,
            rx_errors,
            tx_errors,
            rx_dropped,
            tx_dropped,
            ipv4,
            ipv6,
        });
    }
    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
}

#[derive(Debug, Clone)]
pub struct ZoneConfig {
    pub name: String,
    pub interfaces: Vec<String>,
    pub description: String,
    pub allow_admin_access: bool,
}

impl ZoneConfig {
    pub fn validate(&self) -> Result<(), String> {
        validate_zone_name(&self.name).map_err(|e| format!("{e:?}"))?;
        for i in &self.interfaces {
            validate_interface_name(i).map_err(|e| format!("{e:?}"))?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("name", Value::String(self.name.clone())),
            (
                "interfaces",
                Value::Array(
                    self.interfaces
                        .iter()
                        .map(|s| Value::String(s.clone()))
                        .collect(),
                ),
            ),
            ("description", Value::String(self.description.clone())),
            ("allow_admin_access", Value::Bool(self.allow_admin_access)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct StaticRoute {
    pub id: String,
    pub destination: String,
    pub gateway: String,
    pub interface: Option<String>,
    pub family: String,
    pub metric: u32,
    pub table: String,
    pub description: String,
    pub enabled: bool,
}

impl StaticRoute {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let destination = v.get_str("destination").unwrap_or("").trim().to_string();
        let gateway = v.get_str("gateway").unwrap_or("").trim().to_string();
        let interface = v
            .get_str("interface")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let family = v
            .get_str("family")
            .map(|s| s.trim().to_lowercase())
            .filter(|s| s == "ipv4" || s == "ipv6")
            .unwrap_or_else(|| if destination.contains(':') || gateway.contains(':') { "ipv6".into() } else { "ipv4".into() });
        let metric = v.get_u64("metric").unwrap_or(100) as u32;
        let table = v
            .get_str("table")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("main")
            .to_string();
        let description = v.get_str("description").unwrap_or("").trim().to_string();
        let enabled = v.get_bool("enabled").unwrap_or(true);
        let id = v
            .get_str("id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("rt-{}-{}", destination.replace(['/', ':'], "_"), metric));
        let r = Self { id, destination, gateway, interface, family, metric, table, description, enabled };
        r.validate()?;
        Ok(r)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.destination != "default" {
            parse_cidr_or_ip(&self.destination).map_err(|_| "invalid route destination".to_string())?;
        }
        if !self.gateway.is_empty() {
            let gw: IpAddr = self
                .gateway
                .parse()
                .map_err(|_| "invalid gateway IP".to_string())?;
            if self.family == "ipv4" && !gw.is_ipv4() {
                return Err("IPv4 route requires IPv4 gateway".into());
            }
            if self.family == "ipv6" && !gw.is_ipv6() {
                return Err("IPv6 route requires IPv6 gateway".into());
            }
        } else if self.interface.is_none() {
            return Err("route must specify gateway or interface".into());
        }
        if let Some(ref iface) = self.interface {
            validate_interface_name(iface).map_err(|e| format!("{e:?}"))?;
        }
        if !self.table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') || self.table.is_empty() {
            return Err("invalid routing table name".into());
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("destination", Value::String(self.destination.clone())),
            ("gateway", Value::String(self.gateway.clone())),
            (
                "interface",
                self.interface
                    .as_ref()
                    .map(|s| Value::String(s.clone()))
                    .unwrap_or(Value::Null),
            ),
            ("family", Value::String(self.family.clone())),
            ("metric", Value::Number(self.metric as f64)),
            ("table", Value::String(self.table.clone())),
            ("description", Value::String(self.description.clone())),
            ("enabled", Value::Bool(self.enabled)),
        ])
    }
}

/// Detect the authoritative Linux networking backend on this host.
pub fn detect_network_backend() -> &'static str {
    let is_active = |svc: &str| {
        Command::new("systemctl")
            .args(["is-active", "--quiet", svc])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    if is_active("networking") || Path::new("/etc/network/interfaces").exists() {
        "ifupdown"
    } else if is_active("systemd-networkd") {
        "systemd-networkd"
    } else {
        "iproute2"
    }
}

#[derive(Debug, Clone)]
pub struct InterfaceConfig {
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub enabled: bool,
    pub role: String,
    pub ipv4_mode: String,
    pub ipv4_addresses: Vec<String>,
    pub ipv4_gateway: String,
    pub ipv4_dns: Vec<String>,
    pub ipv4_metric: u32,
    pub accept_dhcp_routes: bool,
    pub accept_dhcp_dns: bool,
    pub ipv6_mode: String,
    pub ipv6_addresses: Vec<String>,
    pub ipv6_gateway: String,
    pub ipv6_dns: Vec<String>,
    pub ipv6_metric: u32,
    pub mtu: u32,
    pub reconciliation_state: String,
    pub last_error: String,
}

impl InterfaceConfig {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let name = v.get_str("name").unwrap_or("").trim().to_string();
        let str_arr = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(|t| t.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };
        let cfg = Self {
            name: name.clone(),
            display_name: v
                .get_str("display_name")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&name)
                .to_string(),
            description: v.get_str("description").unwrap_or("").trim().to_string(),
            enabled: v.get_bool("enabled").unwrap_or(true),
            role: v
                .get_str("role")
                .map(crate::services::canonical_interface_role)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "OTHER".into()),
            ipv4_mode: v
                .get_str("ipv4_mode")
                .map(|s| s.trim().to_lowercase())
                .filter(|s| matches!(s.as_str(), "disabled" | "static" | "dhcp" | "pppoe"))
                .unwrap_or_else(|| "disabled".into()),
            ipv4_addresses: str_arr("ipv4_addresses"),
            ipv4_gateway: v.get_str("ipv4_gateway").unwrap_or("").trim().to_string(),
            ipv4_dns: str_arr("ipv4_dns"),
            ipv4_metric: v.get_u64("ipv4_metric").unwrap_or(100) as u32,
            accept_dhcp_routes: v.get_bool("accept_dhcp_routes").unwrap_or(true),
            accept_dhcp_dns: v.get_bool("accept_dhcp_dns").unwrap_or(true),
            ipv6_mode: v
                .get_str("ipv6_mode")
                .map(|s| s.trim().to_lowercase())
                .filter(|s| matches!(s.as_str(), "disabled" | "static" | "dhcpv6" | "slaac" | "pd"))
                .unwrap_or_else(|| "disabled".into()),
            ipv6_addresses: str_arr("ipv6_addresses"),
            ipv6_gateway: v.get_str("ipv6_gateway").unwrap_or("").trim().to_string(),
            ipv6_dns: str_arr("ipv6_dns"),
            ipv6_metric: v.get_u64("ipv6_metric").unwrap_or(100) as u32,
            mtu: v.get_u64("mtu").unwrap_or(1500) as u32,
            reconciliation_state: v
                .get_str("reconciliation_state")
                .unwrap_or("pending")
                .to_string(),
            last_error: v.get_str("last_error").unwrap_or("").to_string(),
        };
        Ok(cfg)
    }

    pub fn validate(&self, peers: &[InterfaceConfig]) -> Result<(), String> {
        validate_interface_name(&self.name).map_err(|e| format!("{e:?}"))?;
        if !(576..=9216).contains(&self.mtu) {
            return Err("MTU must be between 576 and 9216".into());
        }
        if self.role.is_empty()
            || !self
                .role
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err("invalid interface role".into());
        }
        if self.ipv4_mode == "static" && self.ipv4_addresses.is_empty() {
            return Err("static IPv4 mode requires at least one CIDR address".into());
        }
        for cidr in &self.ipv4_addresses {
            let (ip_str, pfx) = cidr
                .split_once('/')
                .ok_or_else(|| format!("IPv4 address '{cidr}' must include prefix length (e.g. /24)"))?;
            let ip: std::net::Ipv4Addr = ip_str
                .parse()
                .map_err(|_| format!("invalid IPv4 address '{ip_str}'"))?;
            let plen: u8 = pfx
                .parse()
                .map_err(|_| format!("invalid IPv4 prefix length '{pfx}'"))?;
            if plen > 32 {
                return Err(format!("invalid IPv4 prefix length '/{plen}'"));
            }
            for other in peers {
                if other.name == self.name || !other.enabled {
                    continue;
                }
                for o_cidr in &other.ipv4_addresses {
                    if o_cidr == cidr {
                        return Err(format!("duplicate IPv4 address '{cidr}' already assigned to {}", other.name));
                    }
                    if let Some((o_ip_s, o_pfx_s)) = o_cidr.split_once('/') {
                        if let (Ok(o_ip), Ok(o_plen)) = (o_ip_s.parse::<std::net::Ipv4Addr>(), o_pfx_s.parse::<u8>()) {
                            let min_p = plen.min(o_plen);
                            let mask = if min_p == 0 { 0 } else { u32::MAX << (32 - min_p) };
                            if (u32::from(ip) & mask) == (u32::from(o_ip) & mask) {
                                return Err(format!("IPv4 subnet '{cidr}' overlaps with '{o_cidr}' on {}", other.name));
                            }
                        }
                    }
                }
            }
        }
        if !self.ipv4_gateway.is_empty() {
            let _: std::net::Ipv4Addr = self
                .ipv4_gateway
                .parse()
                .map_err(|_| format!("invalid IPv4 gateway '{}'", self.ipv4_gateway))?;
        }
        for dns in &self.ipv4_dns {
            let _: std::net::Ipv4Addr = dns
                .parse()
                .map_err(|_| format!("invalid IPv4 DNS '{}'", dns))?;
        }
        if self.ipv6_mode == "static" && self.ipv6_addresses.is_empty() {
            return Err("static IPv6 mode requires at least one CIDR address".into());
        }
        for cidr in &self.ipv6_addresses {
            let (ip_str, pfx) = cidr
                .split_once('/')
                .ok_or_else(|| format!("IPv6 address '{cidr}' must include prefix length (e.g. /64)"))?;
            let _: std::net::Ipv6Addr = ip_str
                .parse()
                .map_err(|_| format!("invalid IPv6 address '{ip_str}'"))?;
            let plen: u8 = pfx
                .parse()
                .map_err(|_| format!("invalid IPv6 prefix length '{pfx}'"))?;
            if plen > 128 {
                return Err(format!("invalid IPv6 prefix length '/{plen}'"));
            }
        }
        if !self.ipv6_gateway.is_empty() {
            let _: std::net::Ipv6Addr = self
                .ipv6_gateway
                .parse()
                .map_err(|_| format!("invalid IPv6 gateway '{}'", self.ipv6_gateway))?;
        }
        for dns in &self.ipv6_dns {
            let _: std::net::Ipv6Addr = dns
                .parse()
                .map_err(|_| format!("invalid IPv6 DNS '{}'", dns))?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        let arr = |v: &[String]| Value::Array(v.iter().map(|s| Value::String(s.clone())).collect());
        obj(vec![
            ("name", Value::String(self.name.clone())),
            ("display_name", Value::String(self.display_name.clone())),
            ("description", Value::String(self.description.clone())),
            ("enabled", Value::Bool(self.enabled)),
            ("role", Value::String(self.role.clone())),
            ("ipv4_mode", Value::String(self.ipv4_mode.clone())),
            ("ipv4_addresses", arr(&self.ipv4_addresses)),
            ("ipv4_gateway", Value::String(self.ipv4_gateway.clone())),
            ("ipv4_dns", arr(&self.ipv4_dns)),
            ("ipv4_metric", Value::Number(self.ipv4_metric as f64)),
            ("accept_dhcp_routes", Value::Bool(self.accept_dhcp_routes)),
            ("accept_dhcp_dns", Value::Bool(self.accept_dhcp_dns)),
            ("ipv6_mode", Value::String(self.ipv6_mode.clone())),
            ("ipv6_addresses", arr(&self.ipv6_addresses)),
            ("ipv6_gateway", Value::String(self.ipv6_gateway.clone())),
            ("ipv6_dns", arr(&self.ipv6_dns)),
            ("ipv6_metric", Value::Number(self.ipv6_metric as f64)),
            ("mtu", Value::Number(self.mtu as f64)),
            ("reconciliation_state", Value::String(self.reconciliation_state.clone())),
            ("last_error", Value::String(self.last_error.clone())),
        ])
    }
}

/// Render an ifupdown `/etc/network/interfaces.d/aegis-<iface>.cfg` stanza.
pub fn render_ifupdown_iface(cfg: &InterfaceConfig, routes: &[StaticRoute]) -> Result<String, String> {
    validate_interface_name(&cfg.name).map_err(|e| format!("{e:?}"))?;
    let mut out = format!("# Managed by AEGIS ({})\n", cfg.role);
    if !cfg.enabled {
        out.push_str(&format!("# interface {} disabled by administrator\n", cfg.name));
        return Ok(out);
    }
    out.push_str(&format!("auto {}\n", cfg.name));
    match cfg.ipv4_mode.as_str() {
        "static" => {
            let primary = cfg.ipv4_addresses.first().ok_or("missing primary IPv4 address")?;
            out.push_str(&format!("iface {} inet static\n", cfg.name));
            out.push_str(&format!("    address {primary}\n"));
            out.push_str(&format!("    mtu {}\n", cfg.mtu));
            if !cfg.ipv4_gateway.is_empty() {
                out.push_str(&format!("    gateway {}\n", cfg.ipv4_gateway));
            }
            if !cfg.ipv4_dns.is_empty() {
                out.push_str(&format!("    dns-nameservers {}\n", cfg.ipv4_dns.join(" ")));
            }
            for extra in cfg.ipv4_addresses.iter().skip(1) {
                out.push_str(&format!("    up /usr/sbin/ip addr add {extra} dev {} || true\n", cfg.name));
            }
        }
        "dhcp" => {
            out.push_str(&format!("iface {} inet dhcp\n", cfg.name));
            out.push_str(&format!("    mtu {}\n", cfg.mtu));
            out.push_str(&format!("    metric {}\n", cfg.ipv4_metric));
        }
        "pppoe" => {
            out.push_str(&format!("iface {} inet manual\n", cfg.name));
            out.push_str(&format!("    mtu {}\n", cfg.mtu));
        }
        _ => {
            out.push_str(&format!("iface {} inet manual\n", cfg.name));
            out.push_str(&format!("    mtu {}\n", cfg.mtu));
            out.push_str(&format!("    up /usr/sbin/ip link set dev {} up\n", cfg.name));
        }
    }
    match cfg.ipv6_mode.as_str() {
        "static" => {
            if let Some(primary6) = cfg.ipv6_addresses.first() {
                out.push_str(&format!("\niface {} inet6 static\n", cfg.name));
                out.push_str(&format!("    address {primary6}\n"));
                if !cfg.ipv6_gateway.is_empty() {
                    out.push_str(&format!("    gateway {}\n", cfg.ipv6_gateway));
                }
                for extra6 in cfg.ipv6_addresses.iter().skip(1) {
                    out.push_str(&format!("    up /usr/sbin/ip -6 addr add {extra6} dev {} || true\n", cfg.name));
                }
            }
        }
        "dhcpv6" => out.push_str(&format!("\niface {} inet6 dhcp\n", cfg.name)),
        "slaac" | "pd" => out.push_str(&format!("\niface {} inet6 auto\n", cfg.name)),
        _ => {}
    }
    for rt in routes {
        if rt.enabled && rt.interface.as_deref() == Some(cfg.name.as_str()) {
            let ip_cmd = if rt.family == "ipv6" { "/usr/sbin/ip -6" } else { "/usr/sbin/ip" };
            let via = if rt.gateway.is_empty() { String::new() } else { format!(" via {}", rt.gateway) };
            out.push_str(&format!(
                "    up {ip_cmd} route replace {}{} dev {} metric {} table {} || true\n",
                rt.destination, via, cfg.name, rt.metric, rt.table
            ));
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub id: String,
    pub name: String,
    pub interface: String,
    pub family: String,
    pub gateway_ip: String,
    pub metric: u32,
    pub priority: u32,
    pub is_default: bool,
    pub enabled: bool,
    pub monitor_target: String,
    pub monitor_mode: String,
    pub interval_secs: u64,
    pub loss_threshold_pct: f64,
    pub latency_threshold_ms: f64,
    pub fail_threshold: u32,
    pub recover_threshold: u32,
    pub description: String,
    pub status: String,
    pub latency_ms: Option<f64>,
    pub packet_loss_pct: f64,
    pub last_checked: u64,
    pub history: Vec<Value>,
}

impl GatewayConfig {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let name = v.get_str("name").unwrap_or("").trim().to_string();
        let interface = v.get_str("interface").unwrap_or("").trim().to_string();
        let gateway_ip = v.get_str("gateway_ip").unwrap_or("").trim().to_string();
        let family = v
            .get_str("family")
            .map(|s| s.trim().to_lowercase())
            .filter(|s| s == "ipv4" || s == "ipv6")
            .unwrap_or_else(|| if gateway_ip.contains(':') { "ipv6".into() } else { "ipv4".into() });
        let id = v
            .get_str("id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("gw-{}-{}", interface, name.to_lowercase().replace(' ', "-")));
        let monitor_target = v
            .get_str("monitor_target")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&gateway_ip)
            .to_string();
        let monitor_mode = v
            .get_str("monitor_mode")
            .map(|s| s.trim().to_lowercase())
            .filter(|s| matches!(s.as_str(), "icmp" | "tcp" | "http" | "disabled"))
            .unwrap_or_else(|| "icmp".into());
        let g = Self {
            id,
            name: if name.is_empty() { gateway_ip.clone() } else { name },
            interface,
            family,
            gateway_ip,
            metric: v.get_u64("metric").unwrap_or(100) as u32,
            priority: v.get_u64("priority").unwrap_or(10) as u32,
            is_default: v.get_bool("is_default").unwrap_or(false),
            enabled: v.get_bool("enabled").unwrap_or(true),
            monitor_target,
            monitor_mode,
            interval_secs: v.get_u64("interval_secs").unwrap_or(10).max(2),
            loss_threshold_pct: v.get("loss_threshold_pct").and_then(|x| x.as_f64()).unwrap_or(20.0),
            latency_threshold_ms: v.get("latency_threshold_ms").and_then(|x| x.as_f64()).unwrap_or(250.0),
            fail_threshold: v.get_u64("fail_threshold").unwrap_or(3).max(1) as u32,
            recover_threshold: v.get_u64("recover_threshold").unwrap_or(2).max(1) as u32,
            description: v.get_str("description").unwrap_or("").trim().to_string(),
            status: v.get_str("status").unwrap_or("Unknown").to_string(),
            latency_ms: v.get("latency_ms").and_then(|x| x.as_f64()),
            packet_loss_pct: v.get("packet_loss_pct").and_then(|x| x.as_f64()).unwrap_or(0.0),
            last_checked: v.get_u64("last_checked").unwrap_or(0),
            history: v
                .get("history")
                .and_then(|x| x.as_array())
                .map(|a| a.to_vec())
                .unwrap_or_default(),
        };
        g.validate()?;
        Ok(g)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_interface_name(&self.interface).map_err(|e| format!("{e:?}"))?;
        let ip: IpAddr = self
            .gateway_ip
            .parse()
            .map_err(|_| "invalid gateway IP address".to_string())?;
        if self.family == "ipv4" && !ip.is_ipv4() {
            return Err("IPv4 gateway must be an IPv4 address".into());
        }
        if self.family == "ipv6" && !ip.is_ipv6() {
            return Err("IPv6 gateway must be an IPv6 address".into());
        }
        if self.monitor_target.is_empty()
            || self.monitor_target.chars().any(|c| c.is_whitespace() || ";|&$`".contains(c))
        {
            return Err("invalid monitor_target".into());
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("name", Value::String(self.name.clone())),
            ("interface", Value::String(self.interface.clone())),
            ("family", Value::String(self.family.clone())),
            ("gateway_ip", Value::String(self.gateway_ip.clone())),
            ("metric", Value::Number(self.metric as f64)),
            ("priority", Value::Number(self.priority as f64)),
            ("is_default", Value::Bool(self.is_default)),
            ("enabled", Value::Bool(self.enabled)),
            ("monitor_target", Value::String(self.monitor_target.clone())),
            ("monitor_mode", Value::String(self.monitor_mode.clone())),
            ("interval_secs", Value::Number(self.interval_secs as f64)),
            ("loss_threshold_pct", Value::Number(self.loss_threshold_pct)),
            ("latency_threshold_ms", Value::Number(self.latency_threshold_ms)),
            ("fail_threshold", Value::Number(self.fail_threshold as f64)),
            ("recover_threshold", Value::Number(self.recover_threshold as f64)),
            ("description", Value::String(self.description.clone())),
            ("status", Value::String(if self.enabled { self.status.clone() } else { "Disabled".into() })),
            ("latency_ms", self.latency_ms.map(Value::Number).unwrap_or(Value::Null)),
            ("packet_loss_pct", Value::Number(self.packet_loss_pct)),
            ("last_checked", Value::Number(self.last_checked as f64)),
            ("history", Value::Array(self.history.clone())),
        ])
    }
}

/// Probe a gateway using the configured monitoring mode (TCP/HTTP/ICMP/Disabled).
pub fn probe_gateway(gw: &mut GatewayConfig) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    gw.last_checked = now;
    if !gw.enabled {
        gw.status = "Disabled".into();
        gw.latency_ms = None;
        gw.packet_loss_pct = 0.0;
        return;
    }
    if gw.monitor_mode == "disabled" {
        gw.status = "Unknown".into();
        gw.latency_ms = None;
        gw.packet_loss_pct = 0.0;
        return;
    }
    let (ok, lat, loss) = match gw.monitor_mode.as_str() {
        "tcp" | "http" => {
            let target = if gw.monitor_target.contains(':') {
                gw.monitor_target.clone()
            } else if gw.monitor_mode == "http" {
                format!("{}:80", gw.monitor_target)
            } else {
                format!("{}:443", gw.monitor_target)
            };
            let t0 = std::time::Instant::now();
            match target.parse::<std::net::SocketAddr>() {
                Ok(sa) => match std::net::TcpStream::connect_timeout(&sa, std::time::Duration::from_millis(1200)) {
                    Ok(_) => (true, Some(t0.elapsed().as_secs_f64() * 1000.0), 0.0),
                    Err(_) => (false, None, 100.0),
                },
                Err(_) => (false, None, 100.0),
            }
        }
        _ => {
            let ping_bin = if gw.family == "ipv6" { "ping6" } else { "ping" };
            let out = Command::new(ping_bin)
                .args(["-n", "-c", "2", "-W", "1", "-I", &gw.interface, &gw.monitor_target])
                .output();
            match out {
                Ok(o) => {
                    let s = String::from_utf8_lossy(&o.stdout);
                    let loss = s
                        .split(',')
                        .find(|p| p.contains("packet loss"))
                        .and_then(|p| p.split('%').next()?.split_whitespace().last()?.parse::<f64>().ok())
                        .unwrap_or(if o.status.success() { 0.0 } else { 100.0 });
                    let lat = s
                        .lines()
                        .find(|l| l.contains("rtt ") || l.contains("round-trip"))
                        .and_then(|l| l.split('=').nth(1)?.split('/').nth(1)?.trim().parse::<f64>().ok());
                    (o.status.success() && loss < 100.0, lat, loss)
                }
                Err(_) => (false, None, 100.0),
            }
        }
    };
    gw.latency_ms = lat;
    gw.packet_loss_pct = loss;
    gw.status = if !ok {
        "Offline".into()
    } else if loss >= gw.loss_threshold_pct || lat.unwrap_or(0.0) >= gw.latency_threshold_ms {
        "Degraded".into()
    } else {
        "Online".into()
    };
    gw.history.push(obj(vec![
        ("ts", Value::Number(now as f64)),
        ("status", Value::String(gw.status.clone())),
        ("latency_ms", lat.map(Value::Number).unwrap_or(Value::Null)),
        ("loss_pct", Value::Number(loss)),
    ]));
    if gw.history.len() > 20 {
        let drop_n = gw.history.len() - 20;
        gw.history.drain(0..drop_n);
    }
}

/// Observe live kernel routing table (`ip -j route` + `ip -j -6 route`).
pub fn discover_kernel_routes() -> Vec<Value> {
    let mut out = Vec::new();
    for (family, args) in [("ipv4", vec!["-j", "route", "show", "table", "all"]), ("ipv6", vec!["-j", "-6", "route", "show", "table", "all"])] {
        if let Ok(cmd) = Command::new("/usr/sbin/ip").args(&args).output() {
            if cmd.status.success() {
                if let Ok(Value::Array(items)) = json::parse(&String::from_utf8_lossy(&cmd.stdout)) {
                    for it in items {
                        out.push(obj(vec![
                            ("family", Value::String(family.into())),
                            ("destination", Value::String(it.get_str("dst").unwrap_or("default").into())),
                            ("gateway", Value::String(it.get_str("gateway").unwrap_or("").into())),
                            ("interface", Value::String(it.get_str("dev").unwrap_or("").into())),
                            ("protocol", Value::String(it.get_str("protocol").unwrap_or("kernel").into())),
                            ("scope", Value::String(it.get_str("scope").unwrap_or("global").into())),
                            ("metric", Value::Number(it.get_u64("metric").unwrap_or(0) as f64)),
                            ("table", Value::String(it.get_str("table").unwrap_or("main").into())),
                        ]));
                    }
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct DhcpReservation {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
}

#[derive(Debug, Clone)]
pub struct DhcpPool {
    pub interface: String,
    pub range_start: String,
    pub range_end: String,
    pub lease_time: String,
    pub gateway: String,
    pub dns_server: String,
    pub reservations: Vec<DhcpReservation>,
}

impl DhcpPool {
    pub fn validate(&self) -> Result<(), String> {
        validate_interface_name(&self.interface).map_err(|e| format!("{e:?}"))?;
        let _: IpAddr = self.range_start.parse().map_err(|_| "invalid range_start")?;
        let _: IpAddr = self.range_end.parse().map_err(|_| "invalid range_end")?;
        let _: IpAddr = self.gateway.parse().map_err(|_| "invalid gateway")?;
        let _: IpAddr = self.dns_server.parse().map_err(|_| "invalid dns_server")?;
        if self.lease_time.is_empty()
            || !self
                .lease_time
                .bytes()
                .all(|b| b.is_ascii_alphanumeric())
        {
            return Err("invalid lease_time".into());
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("interface", Value::String(self.interface.clone())),
            ("range_start", Value::String(self.range_start.clone())),
            ("range_end", Value::String(self.range_end.clone())),
            ("lease_time", Value::String(self.lease_time.clone())),
            ("gateway", Value::String(self.gateway.clone())),
            ("dns_server", Value::String(self.dns_server.clone())),
            (
                "reservations",
                Value::Array(
                    self.reservations
                        .iter()
                        .map(|r| {
                            obj(vec![
                                ("mac", Value::String(r.mac.clone())),
                                ("ip", Value::String(r.ip.clone())),
                                ("hostname", Value::String(r.hostname.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}

/// Generate a safe `systemd-networkd` `.network` file for an interface.
pub fn render_networkd_unit(
    iface: &str,
    dhcp: bool,
    address_cidr: Option<&str>,
    gateway: Option<&str>,
    dns: &[String],
    mtu: Option<u32>,
    routes: &[StaticRoute],
) -> Result<String, String> {
    validate_interface_name(iface).map_err(|e| format!("{e:?}"))?;
    let mut out = format!("# Managed by AEGIS\n[Match]\nName={iface}\n\n[Network]\n");
    if dhcp {
        out.push_str("DHCP=yes\n");
    } else {
        out.push_str("DHCP=no\n");
        if let Some(addr) = address_cidr {
            parse_cidr_or_ip(addr).map_err(|_| "invalid address CIDR")?;
            out.push_str(&format!("Address={addr}\n"));
        }
        if let Some(gw) = gateway {
            let _: IpAddr = gw.parse().map_err(|_| "invalid gateway IP")?;
            out.push_str(&format!("Gateway={gw}\n"));
        }
    }
    for d in dns {
        let _: IpAddr = d.parse().map_err(|_| "invalid DNS IP")?;
        out.push_str(&format!("DNS={d}\n"));
    }
    out.push_str("IPv4Forwarding=yes\nIPv6Forwarding=yes\n");
    if let Some(m) = mtu {
        if !(576..=9216).contains(&m) {
            return Err("MTU out of range (576..=9216)".into());
        }
        out.push_str(&format!("\n[Link]\nMTUBytes={m}\n"));
    }
    for r in routes {
        r.validate()?;
        out.push_str(&format!(
            "\n[Route]\nDestination={}\nGateway={}\nMetric={}\n",
            r.destination, r.gateway, r.metric
        ));
    }
    Ok(out)
}

/// Generate a safe `dnsmasq` configuration strictly bound to authorized internal interfaces.
pub fn render_dnsmasq_dhcp(pools: &[DhcpPool]) -> Result<String, String> {
    let mut out = String::from(
        "# Managed by AEGIS — DHCP server only (DNS handled separately)\nport=0\nbind-interfaces\ndhcp-authoritative\ndhcp-leasefile=/var/lib/aegis/dhcp.leases\n",
    );
    for p in pools {
        p.validate()?;
        out.push_str(&format!("interface={}\n", p.interface));
        out.push_str(&format!(
            "dhcp-range=interface:{},{},{},{}\n",
            p.interface, p.range_start, p.range_end, p.lease_time
        ));
        out.push_str(&format!(
            "dhcp-option=interface:{},option:router,{}\n",
            p.interface, p.gateway
        ));
        out.push_str(&format!(
            "dhcp-option=interface:{},option:dns-server,{}\n",
            p.interface, p.dns_server
        ));
        for r in &p.reservations {
            let _: IpAddr = r.ip.parse().map_err(|_| "invalid reservation IP")?;
            if !r
                .mac
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':')
                || r.mac.len() != 17
            {
                return Err("invalid reservation MAC".into());
            }
            if r.hostname.is_empty()
                || !r
                    .hostname
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err("invalid reservation hostname".into());
            }
            out.push_str(&format!("dhcp-host={},{},{}\n", r.mac, r.ip, r.hostname));
        }
    }
    Ok(out)
}

/// Generate a safe `chrony` NTP configuration.
pub fn render_chrony_conf(servers: &[String], allow_subnet: Option<&str>) -> Result<String, String> {
    let mut out = String::from("# Managed by AEGIS\n");
    for s in servers {
        if s.is_empty()
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
        {
            return Err("invalid NTP server".into());
        }
        out.push_str(&format!("pool {s} iburst\n"));
    }
    out.push_str("driftfile /var/lib/chrony/chrony.drift\nmakestep 1.0 3\nrtcsync\n");
    if let Some(sub) = allow_subnet {
        parse_cidr_or_ip(sub).map_err(|_| "invalid NTP allow subnet")?;
        out.push_str(&format!("allow {sub}\n"));
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct VlanConfig {
    pub name: String,
    pub parent_if: String,
    pub vlan_id: u16,
    pub role: String,
    pub enabled: bool,
    pub ipv4_cidr: String,
    pub ipv6_cidr: String,
    pub mtu: u32,
    pub description: String,
}

impl VlanConfig {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let parent_if = v.get_str("parent_if").unwrap_or("").trim().to_string();
        let vlan_id = v.get_u64("vlan_id").unwrap_or(0) as u16;
        let name = v
            .get_str("name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{parent_if}.{vlan_id}"));
        let c = Self {
            name,
            parent_if,
            vlan_id,
            role: v.get_str("role").unwrap_or("VLAN").trim().to_uppercase(),
            enabled: v.get_bool("enabled").unwrap_or(true),
            ipv4_cidr: v.get_str("ipv4_cidr").or_else(|| v.get_str("address_cidr")).unwrap_or("").trim().to_string(),
            ipv6_cidr: v.get_str("ipv6_cidr").unwrap_or("").trim().to_string(),
            mtu: v.get_u64("mtu").unwrap_or(1500) as u32,
            description: v.get_str("description").unwrap_or("").trim().to_string(),
        };
        c.validate(&[])?;
        Ok(c)
    }

    pub fn validate(&self, existing: &[VlanConfig]) -> Result<(), String> {
        validate_interface_name(&self.parent_if).map_err(|e| format!("{e:?}"))?;
        validate_interface_name(&self.name).map_err(|e| format!("{e:?}"))?;
        if !(1..=4094).contains(&self.vlan_id) {
            return Err("VLAN ID must be between 1 and 4094".into());
        }
        if !(576..=9216).contains(&self.mtu) {
            return Err("MTU must be between 576 and 9216".into());
        }
        if !self.ipv4_cidr.is_empty() {
            parse_cidr_or_ip(&self.ipv4_cidr).map_err(|_| "invalid VLAN IPv4 CIDR".to_string())?;
        }
        if !self.ipv6_cidr.is_empty() {
            parse_cidr_or_ip(&self.ipv6_cidr).map_err(|_| "invalid VLAN IPv6 CIDR".to_string())?;
        }
        for other in existing {
            if other.name != self.name && other.parent_if == self.parent_if && other.vlan_id == self.vlan_id {
                return Err(format!("duplicate VLAN ID {} on {}", self.vlan_id, self.parent_if));
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("name", Value::String(self.name.clone())),
            ("parent_if", Value::String(self.parent_if.clone())),
            ("vlan_id", Value::Number(self.vlan_id as f64)),
            ("role", Value::String(self.role.clone())),
            ("enabled", Value::Bool(self.enabled)),
            ("ipv4_cidr", Value::String(self.ipv4_cidr.clone())),
            ("ipv6_cidr", Value::String(self.ipv6_cidr.clone())),
            ("mtu", Value::Number(self.mtu as f64)),
            ("description", Value::String(self.description.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct BridgeConfig {
    pub name: String,
    pub members: Vec<String>,
    pub stp: bool,
    pub ipv4_cidr: String,
    pub ipv6_cidr: String,
    pub mtu: u32,
    pub enabled: bool,
    pub description: String,
}

impl BridgeConfig {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let members = v
            .get("members")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|s| s.as_str().map(|t| t.trim().to_string())).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        let c = Self {
            name: v.get_str("name").unwrap_or("").trim().to_string(),
            members,
            stp: v.get_bool("stp").unwrap_or(true),
            ipv4_cidr: v.get_str("ipv4_cidr").or_else(|| v.get_str("address_cidr")).unwrap_or("").trim().to_string(),
            ipv6_cidr: v.get_str("ipv6_cidr").unwrap_or("").trim().to_string(),
            mtu: v.get_u64("mtu").unwrap_or(1500) as u32,
            enabled: v.get_bool("enabled").unwrap_or(true),
            description: v.get_str("description").unwrap_or("").trim().to_string(),
        };
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_interface_name(&self.name).map_err(|e| format!("{e:?}"))?;
        if matches!(self.name.as_str(), "lo" | "ens18" | "eth0") {
            return Err("cannot use protected system interface name for bridge".into());
        }
        for m in &self.members {
            validate_interface_name(m).map_err(|e| format!("{e:?}"))?;
        }
        if !self.ipv4_cidr.is_empty() {
            parse_cidr_or_ip(&self.ipv4_cidr).map_err(|_| "invalid bridge IPv4 CIDR".to_string())?;
        }
        if !self.ipv6_cidr.is_empty() {
            parse_cidr_or_ip(&self.ipv6_cidr).map_err(|_| "invalid bridge IPv6 CIDR".to_string())?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("name", Value::String(self.name.clone())),
            ("members", Value::Array(self.members.iter().map(|s| Value::String(s.clone())).collect())),
            ("stp", Value::Bool(self.stp)),
            ("ipv4_cidr", Value::String(self.ipv4_cidr.clone())),
            ("ipv6_cidr", Value::String(self.ipv6_cidr.clone())),
            ("mtu", Value::Number(self.mtu as f64)),
            ("enabled", Value::Bool(self.enabled)),
            ("description", Value::String(self.description.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct BondConfig {
    pub name: String,
    pub members: Vec<String>,
    pub mode: String,
    pub primary: String,
    pub miimon_ms: u32,
    pub xmit_hash_policy: String,
    pub ipv4_cidr: String,
    pub mtu: u32,
    pub enabled: bool,
    pub description: String,
}

impl BondConfig {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let members = v
            .get("members")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|s| s.as_str().map(|t| t.trim().to_string())).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        let mode = v.get_str("mode").unwrap_or("active-backup").trim().to_string();
        let c = Self {
            name: v.get_str("name").unwrap_or("").trim().to_string(),
            members,
            mode,
            primary: v.get_str("primary").unwrap_or("").trim().to_string(),
            miimon_ms: v.get_u64("miimon_ms").unwrap_or(100) as u32,
            xmit_hash_policy: v.get_str("xmit_hash_policy").unwrap_or("layer3+4").trim().to_string(),
            ipv4_cidr: v.get_str("ipv4_cidr").or_else(|| v.get_str("address_cidr")).unwrap_or("").trim().to_string(),
            mtu: v.get_u64("mtu").unwrap_or(1500) as u32,
            enabled: v.get_bool("enabled").unwrap_or(true),
            description: v.get_str("description").unwrap_or("").trim().to_string(),
        };
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_interface_name(&self.name).map_err(|e| format!("{e:?}"))?;
        if !matches!(self.mode.as_str(), "active-backup" | "802.3ad" | "balance-rr" | "balance-xor") {
            return Err("unsupported bond mode".into());
        }
        for m in &self.members {
            validate_interface_name(m).map_err(|e| format!("{e:?}"))?;
        }
        if !self.primary.is_empty() {
            validate_interface_name(&self.primary).map_err(|e| format!("{e:?}"))?;
        }
        if !self.ipv4_cidr.is_empty() {
            parse_cidr_or_ip(&self.ipv4_cidr).map_err(|_| "invalid bond IPv4 CIDR".to_string())?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("name", Value::String(self.name.clone())),
            ("members", Value::Array(self.members.iter().map(|s| Value::String(s.clone())).collect())),
            ("mode", Value::String(self.mode.clone())),
            ("primary", Value::String(self.primary.clone())),
            ("miimon_ms", Value::Number(self.miimon_ms as f64)),
            ("xmit_hash_policy", Value::String(self.xmit_hash_policy.clone())),
            ("ipv4_cidr", Value::String(self.ipv4_cidr.clone())),
            ("mtu", Value::Number(self.mtu as f64)),
            ("enabled", Value::Bool(self.enabled)),
            ("description", Value::String(self.description.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct VirtualIpConfig {
    pub id: String,
    pub interface: String,
    pub cidr: String,
    pub family: String,
    pub kind: String,
    pub label: String,
    pub enabled: bool,
    pub description: String,
}

impl VirtualIpConfig {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let iface = v.get_str("interface").unwrap_or("").trim().to_string();
        let cidr = v.get_str("cidr").unwrap_or("").trim().to_string();
        let family = if cidr.contains(':') { "ipv6".into() } else { "ipv4".into() };
        let kind = v
            .get_str("kind")
            .map(|s| s.trim().to_lowercase())
            .filter(|s| matches!(s.as_str(), "alias" | "service_vip" | "ha_vip"))
            .unwrap_or_else(|| "alias".into());
        let id = v
            .get_str("id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("vip-{}-{}", iface, cidr.replace(['/', ':', '.'], "_")));
        let c = Self {
            id,
            interface: iface,
            cidr,
            family,
            kind,
            label: v.get_str("label").unwrap_or("").trim().to_string(),
            enabled: v.get_bool("enabled").unwrap_or(true),
            description: v.get_str("description").unwrap_or("").trim().to_string(),
        };
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_interface_name(&self.interface).map_err(|e| format!("{e:?}"))?;
        if !self.cidr.contains('/') {
            return Err("Virtual IP must include prefix length (e.g. /32 or /24)".into());
        }
        parse_cidr_or_ip(&self.cidr).map_err(|_| "invalid Virtual IP CIDR".to_string())?;
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("interface", Value::String(self.interface.clone())),
            ("cidr", Value::String(self.cidr.clone())),
            ("family", Value::String(self.family.clone())),
            ("kind", Value::String(self.kind.clone())),
            ("label", Value::String(self.label.clone())),
            ("enabled", Value::Bool(self.enabled)),
            ("description", Value::String(self.description.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct PbrRuleConfig {
    pub id: String,
    pub priority: u32,
    pub src: String,
    pub dst: String,
    pub iif: String,
    pub table: u32,
    pub gateway: String,
    pub interface: String,
    pub enabled: bool,
    pub description: String,
}

impl PbrRuleConfig {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let priority = v.get_u64("priority").unwrap_or(1000) as u32;
        let table = v.get_u64("table").unwrap_or(100) as u32;
        let id = v
            .get_str("id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("pbr-{priority}-t{table}"));
        let c = Self {
            id,
            priority,
            src: v.get_str("src").unwrap_or("").trim().to_string(),
            dst: v.get_str("dst").unwrap_or("").trim().to_string(),
            iif: v.get_str("iif").unwrap_or("").trim().to_string(),
            table,
            gateway: v.get_str("gateway").unwrap_or("").trim().to_string(),
            interface: v.get_str("interface").unwrap_or("").trim().to_string(),
            enabled: v.get_bool("enabled").unwrap_or(true),
            description: v.get_str("description").unwrap_or("").trim().to_string(),
        };
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(100..=32000).contains(&self.priority) {
            return Err("PBR priority must be between 100 and 32000".into());
        }
        if !(100..=252).contains(&self.table) {
            return Err("PBR routing table ID must be between 100 and 252".into());
        }
        if self.src.is_empty() && self.dst.is_empty() && self.iif.is_empty() {
            return Err("PBR rule requires src, dst, or iif selector".into());
        }
        if !self.src.is_empty() {
            parse_cidr_or_ip(&self.src).map_err(|_| "invalid PBR source CIDR".to_string())?;
        }
        if !self.dst.is_empty() {
            parse_cidr_or_ip(&self.dst).map_err(|_| "invalid PBR destination CIDR".to_string())?;
        }
        if !self.iif.is_empty() {
            validate_interface_name(&self.iif).map_err(|e| format!("{e:?}"))?;
        }
        if !self.gateway.is_empty() {
            let _: IpAddr = self.gateway.parse().map_err(|_| "invalid PBR gateway IP".to_string())?;
        }
        if !self.interface.is_empty() {
            validate_interface_name(&self.interface).map_err(|e| format!("{e:?}"))?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("priority", Value::Number(self.priority as f64)),
            ("src", Value::String(self.src.clone())),
            ("dst", Value::String(self.dst.clone())),
            ("iif", Value::String(self.iif.clone())),
            ("table", Value::Number(self.table as f64)),
            ("gateway", Value::String(self.gateway.clone())),
            ("interface", Value::String(self.interface.clone())),
            ("enabled", Value::Bool(self.enabled)),
            ("description", Value::String(self.description.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct GatewayGroup {
    pub id: String,
    pub name: String,
    pub mode: String,
    pub gateways: Vec<String>,
    pub description: String,
}

impl GatewayGroup {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let name = v.get_str("name").unwrap_or("").trim().to_string();
        if name.is_empty() {
            return Err("gateway group name is required".into());
        }
        let mode = if v.get_str("mode").unwrap_or("failover") == "load_balance" {
            "load_balance".into()
        } else {
            "failover".into()
        };
        let gateways = v
            .get("gateways")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|s| s.as_str().map(|t| t.trim().to_string())).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        let id = v
            .get_str("id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("gwg-{}", name.to_lowercase().replace(' ', "-")));
        Ok(Self {
            id,
            name,
            mode,
            gateways,
            description: v.get_str("description").unwrap_or("").trim().to_string(),
        })
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("name", Value::String(self.name.clone())),
            ("mode", Value::String(self.mode.clone())),
            ("gateways", Value::Array(self.gateways.iter().map(|s| Value::String(s.clone())).collect())),
            ("description", Value::String(self.description.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct DynamicRoutingConfig {
    pub enabled: bool,
    pub router_id: String,
    pub ospf_enabled: bool,
    pub ospf_area: String,
    pub ospf_networks: Vec<String>,
    pub ospf_passive_default: bool,
    pub bgp_enabled: bool,
    pub bgp_asn: u32,
    pub bgp_neighbors: Vec<String>,
    pub bgp_networks: Vec<String>,
    pub redistribute_connected: bool,
    pub redistribute_static: bool,
}

impl Default for DynamicRoutingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            router_id: String::new(),
            ospf_enabled: false,
            ospf_area: "0.0.0.0".into(),
            ospf_networks: Vec::new(),
            ospf_passive_default: true,
            bgp_enabled: false,
            bgp_asn: 65000,
            bgp_neighbors: Vec::new(),
            bgp_networks: Vec::new(),
            redistribute_connected: false,
            redistribute_static: false,
        }
    }
}

impl DynamicRoutingConfig {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let arr = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|s| s.as_str().map(|t| t.trim().to_string())).filter(|s| !s.is_empty()).collect())
                .unwrap_or_default()
        };
        let c = Self {
            enabled: v.get_bool("enabled").unwrap_or(false),
            router_id: v.get_str("router_id").unwrap_or("").trim().to_string(),
            ospf_enabled: v.get_bool("ospf_enabled").unwrap_or(false),
            ospf_area: v.get_str("ospf_area").unwrap_or("0.0.0.0").trim().to_string(),
            ospf_networks: arr("ospf_networks"),
            ospf_passive_default: v.get_bool("ospf_passive_default").unwrap_or(true),
            bgp_enabled: v.get_bool("bgp_enabled").unwrap_or(false),
            bgp_asn: v.get_u64("bgp_asn").unwrap_or(65000) as u32,
            bgp_neighbors: arr("bgp_neighbors"),
            bgp_networks: arr("bgp_networks"),
            redistribute_connected: v.get_bool("redistribute_connected").unwrap_or(false),
            redistribute_static: v.get_bool("redistribute_static").unwrap_or(false),
        };
        if !c.router_id.is_empty() {
            let _: std::net::Ipv4Addr = c.router_id.parse().map_err(|_| "invalid router_id IPv4".to_string())?;
        }
        for n in &c.ospf_networks {
            parse_cidr_or_ip(n).map_err(|_| format!("invalid OSPF network '{n}'"))?;
        }
        for n in &c.bgp_networks {
            parse_cidr_or_ip(n).map_err(|_| format!("invalid BGP network '{n}'"))?;
        }
        Ok(c)
    }

    pub fn render_frr_conf(&self) -> String {
        let mut out = String::from("! Managed by AEGIS (FRRouting)\nfrr defaults traditional\nservice integrated-vtysh-config\n!\n");
        if !self.enabled {
            out.push_str("! Dynamic routing disabled by administrator\n");
            return out;
        }
        if self.ospf_enabled {
            out.push_str("router ospf\n");
            if !self.router_id.is_empty() {
                out.push_str(&format!(" ospf router-id {}\n", self.router_id));
            }
            if self.ospf_passive_default {
                out.push_str(" passive-interface default\n");
            }
            for net in &self.ospf_networks {
                out.push_str(&format!(" network {net} area {}\n", self.ospf_area));
            }
            if self.redistribute_connected {
                out.push_str(" redistribute connected\n");
            }
            if self.redistribute_static {
                out.push_str(" redistribute static\n");
            }
            out.push_str("!\n");
        }
        if self.bgp_enabled {
            out.push_str(&format!("router bgp {}\n", self.bgp_asn));
            if !self.router_id.is_empty() {
                out.push_str(&format!(" bgp router-id {}\n", self.router_id));
            }
            out.push_str(" bgp ebgp-requires-policy\n");
            for nb in &self.bgp_neighbors {
                if let Some((ip, asn)) = nb.split_once('@') {
                    out.push_str(&format!(" neighbor {ip} remote-as {asn}\n"));
                }
            }
            out.push_str(" address-family ipv4 unicast\n");
            for net in &self.bgp_networks {
                out.push_str(&format!("  network {net}\n"));
            }
            if self.redistribute_connected {
                out.push_str("  redistribute connected\n");
            }
            if self.redistribute_static {
                out.push_str("  redistribute static\n");
            }
            out.push_str(" exit-address-family\n!\n");
        }
        out
    }

    pub fn to_json(&self) -> Value {
        let arr = |v: &[String]| Value::Array(v.iter().map(|s| Value::String(s.clone())).collect());
        obj(vec![
            ("enabled", Value::Bool(self.enabled)),
            ("router_id", Value::String(self.router_id.clone())),
            ("ospf_enabled", Value::Bool(self.ospf_enabled)),
            ("ospf_area", Value::String(self.ospf_area.clone())),
            ("ospf_networks", arr(&self.ospf_networks)),
            ("ospf_passive_default", Value::Bool(self.ospf_passive_default)),
            ("bgp_enabled", Value::Bool(self.bgp_enabled)),
            ("bgp_asn", Value::Number(self.bgp_asn as f64)),
            ("bgp_neighbors", arr(&self.bgp_neighbors)),
            ("bgp_networks", arr(&self.bgp_networks)),
            ("redistribute_connected", Value::Bool(self.redistribute_connected)),
            ("redistribute_static", Value::Bool(self.redistribute_static)),
            ("frr_installed", Value::Bool(Path::new("/usr/bin/vtysh").exists() || Path::new("/usr/sbin/bgpd").exists())),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_networkd_and_dnsmasq_configs() {
        let net = render_networkd_unit(
            "lan0",
            false,
            Some("192.168.10.1/24"),
            None,
            &["192.168.10.1".into()],
            Some(1500),
            &[],
        )
        .unwrap();
        assert!(net.contains("Name=lan0"));
        assert!(net.contains("Address=192.168.10.1/24"));

        let dhcp = render_dnsmasq_dhcp(&[DhcpPool {
            interface: "lan0".into(),
            range_start: "192.168.10.100".into(),
            range_end: "192.168.10.200".into(),
            lease_time: "12h".into(),
            gateway: "192.168.10.1".into(),
            dns_server: "192.168.10.1".into(),
            reservations: vec![DhcpReservation {
                mac: "aa:bb:cc:dd:ee:ff".into(),
                ip: "192.168.10.20".into(),
                hostname: "admin-pc".into(),
            }],
        }])
        .unwrap();
        assert!(dhcp.contains("dhcp-host=aa:bb:cc:dd:ee:ff,192.168.10.20,admin-pc"));
        assert!(dhcp.contains("port=0"));
    }

    #[test]
    fn rejects_injection_in_network_units() {
        assert!(render_networkd_unit("eth0\nExec=bad", true, None, None, &[], None, &[]).is_err());
        assert!(render_chrony_conf(&["time.example;id".into()], None).is_err());
    }

    #[test]
    fn validates_interface_overlap_and_renders_ifupdown() {
        let lan = InterfaceConfig::from_json(&obj(vec![
            ("name", Value::String("eth1".into())),
            ("role", Value::String("LAN".into())),
            ("enabled", Value::Bool(true)),
            ("ipv4_mode", Value::String("static".into())),
            ("ipv4_addresses", Value::Array(vec![Value::String("192.168.50.1/24".into()), Value::String("192.168.51.1/24".into())])),
            ("ipv4_dns", Value::Array(vec![Value::String("1.1.1.1".into())])),
            ("mtu", Value::Number(1500.0)),
        ])).unwrap();
        assert!(lan.validate(&[]).is_ok());

        let overlap = InterfaceConfig::from_json(&obj(vec![
            ("name", Value::String("eth2".into())),
            ("role", Value::String("DMZ".into())),
            ("enabled", Value::Bool(true)),
            ("ipv4_mode", Value::String("static".into())),
            ("ipv4_addresses", Value::Array(vec![Value::String("192.168.50.10/24".into())])),
        ])).unwrap();
        assert!(overlap.validate(&[lan.clone()]).is_err());

        let rt = StaticRoute::from_json(&obj(vec![
            ("destination", Value::String("10.99.0.0/16".into())),
            ("gateway", Value::String("192.168.50.254".into())),
            ("interface", Value::String("eth1".into())),
            ("metric", Value::Number(50.0)),
        ])).unwrap();
        let cfg = render_ifupdown_iface(&lan, &[rt]).unwrap();
        assert!(cfg.contains("iface eth1 inet static"));
        assert!(cfg.contains("address 192.168.50.1/24"));
        assert!(cfg.contains("192.168.51.1/24"));
        assert!(cfg.contains("10.99.0.0/16 via 192.168.50.254 dev eth1 metric 50"));
    }

    #[test]
    fn validates_gateway_and_static_route_families() {
        let gw_bad = GatewayConfig::from_json(&obj(vec![
            ("name", Value::String("gw1".into())),
            ("interface", Value::String("eth0".into())),
            ("family", Value::String("ipv4".into())),
            ("gateway_ip", Value::String("fe80::1".into())),
        ]));
        assert!(gw_bad.is_err());
        let gw_ok = GatewayConfig::from_json(&obj(vec![
            ("name", Value::String("gw1".into())),
            ("interface", Value::String("eth0".into())),
            ("gateway_ip", Value::String("192.168.1.1".into())),
            ("monitor_mode", Value::String("tcp".into())),
            ("monitor_target", Value::String("1.1.1.1:443".into())),
        ])).unwrap();
        assert_eq!(gw_ok.family, "ipv4");
    }

    #[test]
    fn validates_vlan_bridge_bond_vip_pbr_and_frr() {
        let v1 = VlanConfig::from_json(&obj(vec![
            ("parent_if", Value::String("eth1".into())),
            ("vlan_id", Value::Number(100.0)),
            ("ipv4_cidr", Value::String("10.100.0.1/24".into())),
        ])).unwrap();
        assert_eq!(v1.name, "eth1.100");
        assert!(v1.validate(&[v1.clone()]).is_ok());

        let br = BridgeConfig::from_json(&obj(vec![
            ("name", Value::String("br0".into())),
            ("members", Value::Array(vec![Value::String("eth1".into()), Value::String("eth2".into())])),
            ("stp", Value::Bool(true)),
        ])).unwrap();
        assert!(br.stp);

        let bd = BondConfig::from_json(&obj(vec![
            ("name", Value::String("bond0".into())),
            ("mode", Value::String("802.3ad".into())),
            ("members", Value::Array(vec![Value::String("eth1".into())])),
        ])).unwrap();
        assert_eq!(bd.mode, "802.3ad");

        let vip = VirtualIpConfig::from_json(&obj(vec![
            ("interface", Value::String("eth0".into())),
            ("cidr", Value::String("192.168.1.50/32".into())),
            ("kind", Value::String("ha_vip".into())),
        ])).unwrap();
        assert_eq!(vip.kind, "ha_vip");

        let pbr = PbrRuleConfig::from_json(&obj(vec![
            ("priority", Value::Number(500.0)),
            ("src", Value::String("10.20.0.0/24".into())),
            ("table", Value::Number(110.0)),
            ("gateway", Value::String("192.168.1.1".into())),
        ])).unwrap();
        assert_eq!(pbr.table, 110);

        let frr = DynamicRoutingConfig::from_json(&obj(vec![
            ("enabled", Value::Bool(true)),
            ("router_id", Value::String("10.0.0.1".into())),
            ("ospf_enabled", Value::Bool(true)),
            ("ospf_networks", Value::Array(vec![Value::String("10.10.0.0/24".into())])),
            ("bgp_enabled", Value::Bool(true)),
            ("bgp_asn", Value::Number(65100.0)),
            ("bgp_neighbors", Value::Array(vec![Value::String("192.0.2.2@65200".into())])),
        ])).unwrap();
        let conf = frr.render_frr_conf();
        assert!(conf.contains("router ospf"));
        assert!(conf.contains("passive-interface default"));
        assert!(conf.contains("router bgp 65100"));
        assert!(conf.contains("bgp ebgp-requires-policy"));
    }
}
