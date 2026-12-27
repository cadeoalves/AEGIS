//! AEGIS Connect — Unified Connector Registry (On-Premises First, zero curl|shell).
//! Tracks capabilities, read/write separation, health states, and native vs adapter status.
#![forbid(unsafe_code)]

use crate::json::{obj, Value};

#[derive(Debug, Clone)]
pub struct ConnectorDef {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub kind: &'static str,   // "native" | "external_adapter" | "roadmap"
    pub access: &'static str, // "read_only" | "read_write"
    pub default_state: &'static str,
    pub license: &'static str,
    pub docs_ref: &'static str,
}

pub fn catalog() -> Vec<ConnectorDef> {
    vec![
        ConnectorDef { id: "cloudflare_tunnel", name: "Cloudflare Tunnel (cloudflared)", category: "edge", kind: "external_adapter", access: "read_write", default_state: "not_configured", license: "Apache-2.0", docs_ref: "https://developers.cloudflare.com/tunnel/" },
        ConnectorDef { id: "cloudflare_gateway", name: "Cloudflare Gateway / Zero Trust", category: "edge", kind: "external_adapter", access: "read_only", default_state: "not_configured", license: "API/SaaS optional", docs_ref: "https://developers.cloudflare.com/api/zero-trust/gateway/" },
        ConnectorDef { id: "cloudflare_dns_waf", name: "Cloudflare DNS / WAF / IP Lists", category: "edge", kind: "external_adapter", access: "read_write", default_state: "not_configured", license: "API/SaaS optional", docs_ref: "docs/CLOUDFLARE_GUIDE.md" },
        ConnectorDef { id: "cloudflare_warp", name: "Cloudflare WARP / Mesh", category: "vpn", kind: "roadmap", access: "read_only", default_state: "unsupported", license: "Proprietary client", docs_ref: "docs/CLOUDFLARE_GUIDE.md" },
        ConnectorDef { id: "wireguard", name: "WireGuard VPN", category: "vpn", kind: "native", access: "read_write", default_state: "disabled", license: "GPL-2.0", docs_ref: "docs/VPN_GUIDE.md" },
        ConnectorDef { id: "ipsec", name: "IPsec (strongSwan)", category: "vpn", kind: "external_adapter", access: "read_write", default_state: "disabled", license: "GPL-2.0", docs_ref: "docs/VPN_GUIDE.md" },
        ConnectorDef { id: "openvpn", name: "OpenVPN", category: "vpn", kind: "external_adapter", access: "read_write", default_state: "disabled", license: "GPL-2.0", docs_ref: "docs/VPN_GUIDE.md" },
        ConnectorDef { id: "tailscale", name: "Tailscale", category: "vpn", kind: "roadmap", access: "read_write", default_state: "disabled", license: "BSD-3-Clause", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "headscale", name: "Headscale (Self-Hosted)", category: "vpn", kind: "roadmap", access: "read_write", default_state: "disabled", license: "BSD-3-Clause", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "netbird", name: "NetBird", category: "vpn", kind: "roadmap", access: "read_write", default_state: "disabled", license: "BSD-3-Clause", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "zerotier", name: "ZeroTier", category: "vpn", kind: "roadmap", access: "read_write", default_state: "disabled", license: "BSL/MPL", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "dns_quad9", name: "Quad9 DNS (DoT/DNSSEC)", category: "dns", kind: "native", access: "read_only", default_state: "disabled", license: "Free public", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "dns_cloudflare", name: "Cloudflare DNS (Standard/Malware/Family)", category: "dns", kind: "native", access: "read_only", default_state: "disabled", license: "Free public", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "dns_nextdns", name: "NextDNS", category: "dns", kind: "external_adapter", access: "read_only", default_state: "disabled", license: "SaaS optional", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "dns_adguard", name: "AdGuard Home", category: "dns", kind: "external_adapter", access: "read_only", default_state: "disabled", license: "GPL-3.0", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "crowdsec", name: "CrowdSec", category: "threat_intel", kind: "roadmap", access: "read_only", default_state: "disabled", license: "MIT", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "misp", name: "MISP", category: "threat_intel", kind: "external_adapter", access: "read_only", default_state: "not_configured", license: "AGPL-3.0", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "threatfox", name: "abuse.ch ThreatFox", category: "threat_intel", kind: "native", access: "read_only", default_state: "disabled", license: "CC0", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "urlhaus", name: "abuse.ch URLhaus", category: "threat_intel", kind: "native", access: "read_only", default_state: "disabled", license: "CC0", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "abuseipdb", name: "AbuseIPDB", category: "threat_intel", kind: "external_adapter", access: "read_only", default_state: "not_configured", license: "API optional", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "zabbix", name: "Zabbix 7.0/7.4 (HTTP Agent + API)", category: "observability", kind: "native", access: "read_only", default_state: "healthy", license: "AGPL-3.0", docs_ref: "docs/telemetry/ZABBIX_GUIDE.md" },
        ConnectorDef { id: "prometheus", name: "Prometheus / OpenMetrics", category: "observability", kind: "native", access: "read_only", default_state: "healthy", license: "Apache-2.0", docs_ref: "docs/telemetry/PROMETHEUS_GUIDE.md" },
        ConnectorDef { id: "grafana", name: "Grafana (Dashboards JSON)", category: "observability", kind: "native", access: "read_only", default_state: "healthy", license: "AGPL-3.0", docs_ref: "docs/telemetry/GRAFANA_GUIDE.md" },
        ConnectorDef { id: "snmpv3", name: "SNMPv3 (authPriv read-only)", category: "observability", kind: "external_adapter", access: "read_only", default_state: "disabled", license: "BSD-like", docs_ref: "docs/telemetry/ARCHITECTURE.md" },
        ConnectorDef { id: "syslog_tls", name: "Syslog RFC5424 over TLS", category: "observability", kind: "external_adapter", access: "read_only", default_state: "disabled", license: "Open standard", docs_ref: "docs/telemetry/ARCHITECTURE.md" },
        ConnectorDef { id: "otel", name: "OpenTelemetry (OTLP)", category: "observability", kind: "external_adapter", access: "read_only", default_state: "disabled", license: "Apache-2.0", docs_ref: "docs/telemetry/ARCHITECTURE.md" },
        ConnectorDef { id: "wazuh", name: "Wazuh SIEM", category: "observability", kind: "roadmap", access: "read_only", default_state: "disabled", license: "GPL-2.0", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "ldap_ad", name: "LDAP / Active Directory", category: "identity", kind: "external_adapter", access: "read_only", default_state: "not_configured", license: "Open standard", docs_ref: "docs/NAC_GUIDE.md" },
        ConnectorDef { id: "radius", name: "RADIUS", category: "identity", kind: "external_adapter", access: "read_only", default_state: "not_configured", license: "Open standard", docs_ref: "docs/NAC_GUIDE.md" },
        ConnectorDef { id: "oidc_saml", name: "OIDC / SAML", category: "identity", kind: "roadmap", access: "read_only", default_state: "unsupported", license: "Open standard", docs_ref: "docs/LOCAL_IDENTITY.md" },
        ConnectorDef { id: "ddns", name: "Dynamic DNS", category: "services", kind: "roadmap", access: "read_write", default_state: "disabled", license: "Open standard", docs_ref: "docs/CONNECTOR_MATRIX.md" },
        ConnectorDef { id: "acme", name: "ACME Certificates", category: "services", kind: "roadmap", access: "read_write", default_state: "disabled", license: "Open standard", docs_ref: "docs/CERTIFICATE_AUTHORITY.md" },
    ]
}

fn bin_exists(name: &str) -> bool {
    std::process::Command::new("which")
        .arg(name)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn list_json() -> Value {
    let items: Vec<Value> = catalog()
        .into_iter()
        .map(|c| {
            let installed = match c.id {
                "cloudflare_tunnel" => bin_exists("cloudflared"),
                "wireguard" => bin_exists("wg"),
                "ipsec" => bin_exists("ipsec"),
                "openvpn" => bin_exists("openvpn"),
                "zabbix" | "prometheus" | "grafana" | "dns_quad9" | "dns_cloudflare" | "threatfox" | "urlhaus" => true,
                _ => false,
            };
            obj(vec![
                ("id", Value::String(c.id.into())),
                ("name", Value::String(c.name.into())),
                ("category", Value::String(c.category.into())),
                ("kind", Value::String(c.kind.into())),
                ("access", Value::String(c.access.into())),
                ("state", Value::String(c.default_state.into())),
                ("binary_installed", Value::Bool(installed)),
                ("license", Value::String(c.license.into())),
                ("docs_ref", Value::String(c.docs_ref.into())),
                ("cloud_optional", Value::Bool(true)),
            ])
        })
        .collect();
    obj(vec![
        ("total", Value::Number(items.len() as f64)),
        ("cloud_required", Value::Bool(false)),
        ("auto_default_route_change", Value::Bool(false)),
        ("connectors", Value::Array(items)),
    ])
}

#[derive(Debug, Clone)]
pub struct ConnectPeer {
    pub device_id: String,
    pub device_name: String,
    pub public_key: String,
    pub virtual_ip: String,
    pub tunnel_mode: String,
    pub enrolled_at: u64,
    pub revoked: bool,
}

impl ConnectPeer {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("device_id", Value::String(self.device_id.clone())),
            ("device_name", Value::String(self.device_name.clone())),
            ("public_key", Value::String(self.public_key.clone())),
            ("virtual_ip", Value::String(self.virtual_ip.clone())),
            ("tunnel_mode", Value::String(self.tunnel_mode.clone())),
            ("enrolled_at", Value::Number(self.enrolled_at as f64)),
            ("revoked", Value::Bool(self.revoked)),
        ])
    }
}

#[derive(Debug, Clone, Default)]
pub struct ConnectServerState {
    pub invites: Vec<(String, u64, bool)>,
    pub peers: Vec<ConnectPeer>,
}

impl ConnectServerState {
    pub fn create_invite(&mut self, ttl_secs: u64) -> Result<String, String> {
        let tok = crate::auth::csprng_hex(16)?;
        let exp = crate::auth::now_epoch() + ttl_secs.clamp(60, 86400);
        self.invites.push((tok.clone(), exp, false));
        Ok(tok)
    }

    pub fn enroll_peer(&mut self, token: &str, device_name: &str, pubkey: &str, mode: &str) -> Result<ConnectPeer, String> {
        let now = crate::auth::now_epoch();
        let inv = self
            .invites
            .iter_mut()
            .find(|(t, exp, used)| t == token && !*used && *exp >= now)
            .ok_or_else(|| "invalid, used, or expired enrollment token".to_string())?;
        if pubkey.trim().len() < 32 || pubkey.contains('\n') {
            return Err("invalid WireGuard public key".into());
        }
        inv.2 = true;
        let idx = (self.peers.len() as u8).saturating_add(2).min(250);
        let dev_id = crate::auth::csprng_hex(8)?;
        let peer = ConnectPeer {
            device_id: dev_id,
            device_name: device_name.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')).take(32).collect(),
            public_key: pubkey.trim().into(),
            virtual_ip: format!("10.254.0.{idx}/24"),
            tunnel_mode: if mode == "full" { "full".into() } else { "split".into() },
            enrolled_at: now,
            revoked: false,
        };
        self.peers.push(peer.clone());
        Ok(peer)
    }

    pub fn revoke_peer(&mut self, device_id: &str) -> Result<(), String> {
        let p = self.peers.iter_mut().find(|x| x.device_id == device_id).ok_or_else(|| "device not found".to_string())?;
        p.revoked = true;
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("profile", ast_profile_json()),
            ("peers", Value::Array(self.peers.iter().map(|p| p.to_json()).collect())),
        ])
    }

    pub fn save_to(&self, path: &std::path::Path) -> Result<(), String> {
        let invs: Vec<Value> = self.invites.iter().map(|(t, e, u)| obj(vec![
            ("token", Value::String(t.clone())), ("expires_at", Value::Number(*e as f64)), ("used", Value::Bool(*u)),
        ])).collect();
        let v = obj(vec![
            ("invites", Value::Array(invs)),
            ("peers", Value::Array(self.peers.iter().map(|p| p.to_json()).collect())),
        ]);
        crate::store::atomic_write_file(path, v.to_json_string().as_bytes(), Some(0o600)).map_err(|e| e.to_string())
    }

    pub fn load_from(path: &std::path::Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else { return Self::default() };
        let Ok(v) = crate::json::parse(&raw) else { return Self::default() };
        let mut st = Self::default();
        if let Some(arr) = v.get("invites").and_then(|x| x.as_array()) {
            for i in arr {
                st.invites.push((i.get_str("token").unwrap_or("").into(), i.get_u64("expires_at").unwrap_or(0), i.get_bool("used").unwrap_or(false)));
            }
        }
        if let Some(arr) = v.get("peers").and_then(|x| x.as_array()) {
            for p in arr {
                st.peers.push(ConnectPeer {
                    device_id: p.get_str("device_id").unwrap_or("").into(),
                    device_name: p.get_str("device_name").unwrap_or("").into(),
                    public_key: p.get_str("public_key").unwrap_or("").into(),
                    virtual_ip: p.get_str("virtual_ip").unwrap_or("").into(),
                    tunnel_mode: p.get_str("tunnel_mode").unwrap_or("split").into(),
                    enrolled_at: p.get_u64("enrolled_at").unwrap_or(0),
                    revoked: p.get_bool("revoked").unwrap_or(false),
                });
            }
        }
        st
    }
}

pub fn default_connect_server_path() -> std::path::PathBuf {
    std::path::PathBuf::from("/var/lib/aegis/connect_server.json")
}

pub fn ast_profile_json() -> Value {
    obj(vec![
        ("protocol", Value::String("AST".into())),
        ("name", Value::String("AEGIS Secure Tunnel".into())),
        ("data_plane", Value::String("wireguard".into())),
        ("control_plane", Value::String("tls1.3+mTLS (X25519MLKEM768 when negotiated)".into())),
        ("data_plane_post_quantum_claimed", Value::Bool(false)),
        ("cloud_required", Value::Bool(false)),
        ("clients", Value::Array(vec![
            Value::String("linux-cli-systemd".into()),
            Value::String("linux-gui".into()),
            Value::String("windows-10-11".into()),
            Value::String("macos".into()),
        ])),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_includes_cloudflare_observability_and_never_requires_cloud() {
        let j = list_json();
        assert_eq!(j.get_bool("cloud_required"), Some(false));
        assert!(j.get_u64("total").unwrap() >= 25);
        let ast = ast_profile_json();
        assert_eq!(ast.get_str("protocol"), Some("AST"));
        assert_eq!(ast.get_bool("data_plane_post_quantum_claimed"), Some(false));

        let mut srv = ConnectServerState::default();
        let tok = srv.create_invite(600).unwrap();
        assert!(srv.enroll_peer("bad-token", "pc", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "split").is_err());
        let peer = srv.enroll_peer(&tok, "qa-linux", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "full").unwrap();
        assert_eq!(peer.virtual_ip, "10.254.0.2/24");
        assert!(srv.enroll_peer(&tok, "replay", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "split").is_err());
        srv.revoke_peer(&peer.device_id).unwrap();
        assert!(srv.peers[0].revoked);
    }
}
