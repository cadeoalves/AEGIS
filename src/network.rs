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
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

impl DiscoveredInterface {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("name", Value::String(self.name.clone())),
            ("mac", Value::String(self.mac.clone())),
            ("mtu", Value::Number(self.mtu as f64)),
            ("operstate", Value::String(self.operstate.clone())),
            ("rx_bytes", Value::Number(self.rx_bytes as f64)),
            ("tx_bytes", Value::Number(self.tx_bytes as f64)),
            (
                "ipv4",
                Value::Array(self.ipv4.iter().map(|s| Value::String(s.clone())).collect()),
            ),
            (
                "ipv6",
                Value::Array(self.ipv6.iter().map(|s| Value::String(s.clone())).collect()),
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
        let rx_bytes = read_trim("statistics/rx_bytes").parse().unwrap_or(0);
        let tx_bytes = read_trim("statistics/tx_bytes").parse().unwrap_or(0);
        let (ipv4, ipv6) = addrs_by_if.remove(&name).unwrap_or_default();
        result.push(DiscoveredInterface {
            name,
            mac,
            mtu,
            operstate,
            rx_bytes,
            tx_bytes,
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
    pub destination: String,
    pub gateway: String,
    pub interface: Option<String>,
    pub metric: u32,
}

impl StaticRoute {
    pub fn validate(&self) -> Result<(), String> {
        parse_cidr_or_ip(&self.destination).map_err(|_| "invalid route destination".to_string())?;
        let _: IpAddr = self
            .gateway
            .parse()
            .map_err(|_| "invalid gateway IP".to_string())?;
        if let Some(ref iface) = self.interface {
            validate_interface_name(iface).map_err(|e| format!("{e:?}"))?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("destination", Value::String(self.destination.clone())),
            ("gateway", Value::String(self.gateway.clone())),
            (
                "interface",
                self.interface
                    .as_ref()
                    .map(|s| Value::String(s.clone()))
                    .unwrap_or(Value::Null),
            ),
            ("metric", Value::Number(self.metric as f64)),
        ])
    }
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
}
