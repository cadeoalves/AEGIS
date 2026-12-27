//! DNS policy model, Unbound resolver config generation (DNSSEC, DoT/DoH, split DNS,
//! local records, rate limit), and threat feed lifecycle (license, expiry, rollback).

use crate::json::{obj, Value};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsAction {
    Allow,
    Block,
    Monitor,
    Alert,
    RateLimit,
    TempBlock,
}

impl DnsAction {
    pub fn as_str(self) -> &'static str {
        match self {
            DnsAction::Allow => "allow",
            DnsAction::Block => "block",
            DnsAction::Monitor => "monitor",
            DnsAction::Alert => "alert",
            DnsAction::RateLimit => "rate_limit",
            DnsAction::TempBlock => "temp_block",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "allow" => Some(DnsAction::Allow),
            "block" => Some(DnsAction::Block),
            "monitor" => Some(DnsAction::Monitor),
            "alert" => Some(DnsAction::Alert),
            "rate_limit" => Some(DnsAction::RateLimit),
            "temp_block" => Some(DnsAction::TempBlock),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DnsPolicyRule {
    pub id: String,
    pub domain_pattern: String, // exact or "*.example.com"
    pub action: DnsAction,
    pub zone: Option<String>,
    pub device_ip: Option<String>,
    pub ttl_secs: u32,
    pub reason: String,
}

impl DnsPolicyRule {
    pub fn matches(&self, domain: &str, zone: Option<&str>, device: Option<&str>) -> bool {
        if let Some(ref rz) = self.zone {
            if zone != Some(rz.as_str()) {
                return false;
            }
        }
        if let Some(ref rd) = self.device_ip {
            if device != Some(rd.as_str()) {
                return false;
            }
        }
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        let p = self.domain_pattern.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = p.strip_prefix("*.") {
            d == suffix || d.ends_with(&format!(".{suffix}"))
        } else {
            d == p
        }
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("domain_pattern", Value::String(self.domain_pattern.clone())),
            ("action", Value::String(self.action.as_str().into())),
            (
                "zone",
                self.zone
                    .as_ref()
                    .map(|s| Value::String(s.clone()))
                    .unwrap_or(Value::Null),
            ),
            (
                "device_ip",
                self.device_ip
                    .as_ref()
                    .map(|s| Value::String(s.clone()))
                    .unwrap_or(Value::Null),
            ),
            ("ttl_secs", Value::Number(self.ttl_secs as f64)),
            ("reason", Value::String(self.reason.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct DnsFeed {
    pub id: String,
    pub name: String,
    pub license: String,
    pub attribution: String,
    pub version: String,
    pub enabled: bool,
    pub entry_count: usize,
    pub expires_at: u64,
    pub health: String, // "healthy" | "degraded" | "expired"
}

impl DnsFeed {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("name", Value::String(self.name.clone())),
            ("license", Value::String(self.license.clone())),
            ("attribution", Value::String(self.attribution.clone())),
            ("version", Value::String(self.version.clone())),
            ("enabled", Value::Bool(self.enabled)),
            ("entry_count", Value::Number(self.entry_count as f64)),
            ("expires_at", Value::Number(self.expires_at as f64)),
            ("health", Value::String(self.health.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct DnsUpstream {
    pub address: String,
    pub port: u16,
    pub tls_name: Option<String>, // Enables DoT when present
}

#[derive(Debug, Clone)]
pub struct DnsResolverConfig {
    pub listen_addrs: Vec<String>,
    pub access_control_cidrs: Vec<String>,
    pub dnssec_enabled: bool,
    pub dot_enabled: bool,
    pub upstreams: Vec<DnsUpstream>,
    pub local_records: Vec<(String, String)>, // (fqdn, ip)
    pub split_dns: Vec<(String, String)>,     // (zone, upstream_ip)
    pub ratelimit_qps: u32,
}

impl Default for DnsResolverConfig {
    fn default() -> Self {
        Self {
            listen_addrs: vec!["127.0.0.1".into()],
            access_control_cidrs: vec!["127.0.0.0/8".into()],
            dnssec_enabled: true,
            dot_enabled: true,
            upstreams: vec![
                DnsUpstream {
                    address: "1.1.1.1".into(),
                    port: 853,
                    tls_name: Some("cloudflare-dns.com".into()),
                },
                DnsUpstream {
                    address: "9.9.9.9".into(),
                    port: 853,
                    tls_name: Some("dns.quad9.net".into()),
                },
            ],
            local_records: vec![("aegis.local".into(), "127.0.0.1".into())],
            split_dns: Vec::new(),
            ratelimit_qps: 1000,
        }
    }
}

pub fn is_valid_fqdn(name: &str) -> bool {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    trimmed.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Render a hardened `unbound.conf` supporting DNSSEC, DoT upstreams, split DNS,
/// local records, and rate limiting. Never enables indiscriminate TLS MITM.
pub fn render_unbound_conf(cfg: &DnsResolverConfig, blocked_domains: &[String]) -> Result<String, String> {
    let mut out = String::from(
        "# Managed by AEGIS DNS Intelligence\nserver:\n    verbosity: 1\n    do-ip4: yes\n    do-ip6: yes\n    do-udp: yes\n    do-tcp: yes\n    hide-identity: yes\n    hide-version: yes\n    qname-minimisation: yes\n    harden-glue: yes\n    harden-dnssec-stripped: yes\n",
    );
    for addr in &cfg.listen_addrs {
        let _: IpAddr = addr.parse().map_err(|_| "invalid listen address")?;
        out.push_str(&format!("    interface: {addr}\n"));
    }
    for cidr in &cfg.access_control_cidrs {
        crate::policy::parse_cidr_or_ip(cidr).map_err(|_| "invalid access-control CIDR")?;
        out.push_str(&format!("    access-control: {cidr} allow\n"));
    }
    out.push_str("    access-control: 0.0.0.0/0 refuse\n");
    out.push_str("    access-control: ::/0 refuse\n");
    out.push_str(&format!("    ratelimit: {}\n", cfg.ratelimit_qps));
    if cfg.dnssec_enabled {
        out.push_str("    auto-trust-anchor-file: \"/var/lib/unbound/root.key\"\n");
    }
    for (fqdn, ip) in &cfg.local_records {
        if !is_valid_fqdn(fqdn) {
            return Err(format!("invalid local record FQDN: {fqdn}"));
        }
        let parsed: IpAddr = ip.parse().map_err(|_| "invalid local record IP")?;
        let rr = match parsed {
            IpAddr::V4(_) => "A",
            IpAddr::V6(_) => "AAAA",
        };
        out.push_str(&format!("    local-data: \"{fqdn}. IN {rr} {parsed}\"\n"));
    }
    for domain in blocked_domains {
        if !is_valid_fqdn(domain) {
            continue;
        }
        out.push_str(&format!("    local-zone: \"{domain}.\" always_nxdomain\n"));
    }
    for (zone, upstream) in &cfg.split_dns {
        if !is_valid_fqdn(zone) {
            return Err(format!("invalid split DNS zone: {zone}"));
        }
        let _: IpAddr = upstream.parse().map_err(|_| "invalid split DNS upstream")?;
        out.push_str(&format!(
            "\nforward-zone:\n    name: \"{zone}.\"\n    forward-addr: {upstream}\n"
        ));
    }
    out.push_str("\nforward-zone:\n    name: \".\"\n");
    if cfg.dot_enabled {
        out.push_str("    forward-tls-upstream: yes\n");
    }
    for up in &cfg.upstreams {
        let _: IpAddr = up.address.parse().map_err(|_| "invalid upstream IP")?;
        if cfg.dot_enabled {
            if let Some(ref tls) = up.tls_name {
                if !is_valid_fqdn(tls) {
                    return Err("invalid upstream TLS name".into());
                }
                out.push_str(&format!(
                    "    forward-addr: {}@{}#{tls}\n",
                    up.address, up.port
                ));
            } else {
                out.push_str(&format!("    forward-addr: {}@{}\n", up.address, up.port));
            }
        } else {
            out.push_str(&format!("    forward-addr: {}@{}\n", up.address, up.port));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_and_wildcard_dns_policies() {
        let rule = DnsPolicyRule {
            id: "blk".into(),
            domain_pattern: "*.bad.example".into(),
            action: DnsAction::Block,
            zone: Some("lan".into()),
            device_ip: None,
            ttl_secs: 300,
            reason: "feed".into(),
        };
        assert!(rule.matches("sub.bad.example", Some("lan"), None));
        assert!(rule.matches("bad.example", Some("lan"), None));
        assert!(!rule.matches("sub.bad.example", Some("dmz"), None));
        assert!(!rule.matches("notbad.example", Some("lan"), None));
    }

    #[test]
    fn renders_hardened_unbound_with_dnssec_and_dot() {
        let conf = render_unbound_conf(&DnsResolverConfig::default(), &["evil.example".into()]).unwrap();
        assert!(conf.contains("forward-tls-upstream: yes"));
        assert!(conf.contains("auto-trust-anchor-file"));
        assert!(conf.contains("always_nxdomain"));
        assert!(conf.contains("access-control: 0.0.0.0/0 refuse"));
    }
}
