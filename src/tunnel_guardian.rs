//! AEGIS Tunnel Guardian (ATG) — Unauthorized Tunnel Prevention (Phase 17.6.3)
//!
//! Manages outbound egress policy modes, Authorized Tunnel Registry,
//! provider-specific Cloudflare Tunnel (TCP/UDP 7844) restriction while preserving
//! ordinary HTTPS (:443), port-based conntrack classification (honestly labeled
//! as OBSERVED_PORT_MATCH — never universal encrypted detection!), and real
//! `nftables` ruleset rendering (`table inet aegis_tunnel_guard`). Pure safe Rust.

use crate::auth::now_epoch;
use crate::json::{obj, parse, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::Path;

const CFG_FILE: &str = "/var/lib/aegis/tunnel_guardian/config.json";

pub const EGRESS_MODES: &[&str] = &["monitor", "advisory", "balanced", "enterprise", "strict_allowlist"];

pub const SIGNATURE_PORTS: &[(&str, &str, u16)] = &[
    ("cloudflare_tunnel", "Cloudflare Tunnel (cloudflared)", 7844),
    ("wireguard", "WireGuard VPN", 51820),
    ("openvpn", "OpenVPN", 1194),
    ("ipsec_ike", "IPsec IKE", 500),
    ("ipsec_nat", "IPsec NAT-T", 4500),
    ("socks_proxy", "SOCKS Proxy", 1080),
    ("http_proxy", "HTTP Proxy", 3128),
    ("tor_or", "Tor Relay/Guard", 9001),
    ("tor_socks", "Tor SOCKS", 9050),
    ("ssh_tunnel", "SSH (possible reverse tunnel)", 22),
];

pub fn default_config() -> Value {
    obj(vec![
        ("mode", Value::String("balanced".into())),
        ("block_unauthorized_cloudflared_7844", Value::Bool(true)),
        ("block_unauthorized_tor", Value::Bool(true)),
        ("block_unauthorized_proxies", Value::Bool(false)),
        ("block_unauthorized_vpn", Value::Bool(false)),
        ("lan_interface", Value::String(String::new())),
        ("authorized_tunnels", Value::Array(Vec::new())),
        ("updated_epoch", Value::Number(now_epoch() as f64)),
    ])
}

pub fn load_config() -> Value {
    fs::read_to_string(CFG_FILE)
        .ok()
        .and_then(|s| parse(&s).ok())
        .unwrap_or_else(default_config)
}

pub fn save_config(cfg: &Value) -> Result<Value, String> {
    let mode = cfg.get_str("mode").unwrap_or("balanced");
    if !EGRESS_MODES.contains(&mode) {
        return Err(format!("Unsupported egress mode '{mode}'"));
    }
    fs::create_dir_all("/var/lib/aegis/tunnel_guardian").map_err(|e| e.to_string())?;
    let mut m = cfg.as_object().cloned().unwrap_or_default();
    m.insert("updated_epoch".into(), Value::Number(now_epoch() as f64));
    let out = Value::Object(m);
    atomic_write_file(Path::new(CFG_FILE), out.to_json_string().as_bytes(), Some(0o640)).map_err(|e| e.to_string())?;
    Ok(out)
}

/// Renders real `nftables` rules for `table inet aegis_tunnel_guard`.
/// Blocks ONLY unauthorized tunnel ports (e.g. TCP/UDP 7844) while preserving ordinary HTTPS :443!
pub fn render_nft_ruleset(cfg: &Value, detected_lan_if: &str) -> String {
    let mode = cfg.get_str("mode").unwrap_or("balanced");
    if mode == "monitor" || mode == "advisory" {
        return "# AEGIS Tunnel Guardian (monitor/advisory mode — no active drops)\n".into();
    }
    let lan_if = cfg.get_str("lan_interface").filter(|s| !s.is_empty()).unwrap_or(detected_lan_if).trim();
    if lan_if.is_empty() || !lan_if.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-') {
        return "# AEGIS Tunnel Guardian (no valid LAN interface detected - skipped)\n".into();
    }
    let mut out = format!(
        "table inet aegis_tunnel_guard {{\n  chain forward_tg {{\n    type filter hook forward priority filter - 3; policy accept;\n"
    );
    // Explicitly authorized connector IPs bypass port 7844/VPN restrictions (scoped by protocol/port!)
    if let Some(Value::Array(auths)) = cfg.get("authorized_tunnels") {
        for t in auths {
            if !t.get_bool("enabled").unwrap_or(true) || t.get_bool("revoked").unwrap_or(false) { continue; }
            let src = t.get_str("source_ip").unwrap_or("").trim();
            let port = t.get_u64("port").unwrap_or(7844);
            if !src.is_empty() && port > 0 && port <= 65535 && src.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '/') {
                out.push_str(&format!(
                    "    iifname \"{lan_if}\" ip saddr {src} tcp dport {port} counter accept comment \"atg_auth_tcp\"\n"
                ));
                out.push_str(&format!(
                    "    iifname \"{lan_if}\" ip saddr {src} udp dport {port} counter accept comment \"atg_auth_udp\"\n"
                ));
            }
        }
    }
    if cfg.get_bool("block_unauthorized_cloudflared_7844").unwrap_or(true) {
        out.push_str(&format!(
            "    iifname \"{lan_if}\" tcp dport 7844 counter drop comment \"atg_block_cf_7844_tcp\"\n"
        ));
        out.push_str(&format!(
            "    iifname \"{lan_if}\" udp dport 7844 counter drop comment \"atg_block_cf_7844_udp\"\n"
        ));
    }
    if cfg.get_bool("block_unauthorized_tor").unwrap_or(true) {
        out.push_str(&format!(
            "    iifname \"{lan_if}\" tcp dport {{ 9001, 9050 }} counter drop comment \"atg_block_tor\"\n"
        ));
    }
    if cfg.get_bool("block_unauthorized_proxies").unwrap_or(false) {
        out.push_str(&format!(
            "    iifname \"{lan_if}\" tcp dport {{ 1080, 3128 }} counter drop comment \"atg_block_proxies\"\n"
        ));
    }
    if cfg.get_bool("block_unauthorized_vpn").unwrap_or(false) {
        out.push_str(&format!(
            "    iifname \"{lan_if}\" udp dport {{ 51820, 1194, 500, 4500 }} counter drop comment \"atg_block_vpn\"\n"
        ));
    }
    out.push_str("  }\n}\n");
    out
}

/// Inspects live conntrack text and identifies observable tunnel/proxy candidates honestly.
pub fn detect_from_conntrack(raw_conntrack: &str) -> Vec<Value> {
    let mut hits = Vec::new();
    for ln in raw_conntrack.lines() {
        let mut dport: u16 = 0;
        let mut src = String::new();
        let mut dst = String::new();
        
        let parts: Vec<&str> = ln.split_whitespace().collect();
        if parts.len() < 6 { continue; }
        let proto = parts[2].to_string();
        for tok in &parts[5..] {
            if let Some((k, v)) = tok.split_once('=') {
                match k {
                    "src" if src.is_empty() => src = v.into(),
                    "dst" if dst.is_empty() => dst = v.into(),
                    "dport" if dport == 0 => dport = v.parse().unwrap_or(0),
                    _ => {}
                }
            }
        }
        if let Some((sig_id, label, _)) = SIGNATURE_PORTS.iter().find(|(_, _, p)| *p == dport) {
            hits.push(obj(vec![
                ("signature", Value::String((*sig_id).into())),
                ("label", Value::String((*label).into())),
                ("confidence", Value::String("OBSERVED_PORT_MATCH".into())),
                ("proto", Value::String(proto)),
                ("src", Value::String(src)),
                ("dst", Value::String(dst)),
                ("dport", Value::Number(dport as f64)),
            ]));
        }
    }
    hits
}

pub fn overview_json(detected_lan_if: &str, conntrack_raw: Option<&str>) -> Value {
    let cfg = load_config();
    let detections = conntrack_raw.map(detect_from_conntrack).unwrap_or_default();
    let preview = render_nft_ruleset(&cfg, detected_lan_if);
    obj(vec![
        ("config", cfg),
        ("modes", Value::Array(EGRESS_MODES.iter().map(|m| Value::String((*m).into())).collect())),
        ("detected_tunnels", Value::Array(detections)),
        ("nft_preview", Value::String(preview)),
        ("limitations", Value::Array(vec![
            Value::String("Port/metadata matching cannot universally identify arbitrary encrypted tunnels over HTTPS/443 or QUIC.".into()),
            Value::String("Cloudflare ordinary HTTPS (:443) websites are preserved; only unauthorized :7844 TCP/UDP is restricted.".into()),
            Value::String("Source IP/MAC alone is not strong identity — combine with Endpoint Guardian or dedicated connector hosts.".into()),
        ])),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_cf_7844_block_preserving_443() {
        let cfg = default_config();
        let nft = render_nft_ruleset(&cfg, "eth1");
        assert!(nft.contains("tcp dport 7844 counter drop"));
        assert!(nft.contains("udp dport 7844 counter drop"));
        assert!(!nft.contains("dport 443"));
    }

    #[test]
    fn rejects_unsafe_interface_name() {
        let cfg = default_config();
        let nft = render_nft_ruleset(&cfg, "eth1; flush ruleset");
        assert!(nft.starts_with('#'));
        assert!(!nft.contains("table inet aegis_tunnel_guard"));
    }

    #[test]
    fn detects_tunnel_port_honestly() {
        let sample = "ipv4 2 tcp 6 300 ESTABLISHED src=10.0.0.5 dst=198.41.192.7 sport=51111 dport=7844 packets=3 bytes=300\n";
        let hits = detect_from_conntrack(sample);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].get_str("signature"), Some("cloudflare_tunnel"));
        assert_eq!(hits[0].get_str("confidence"), Some("OBSERVED_PORT_MATCH"));
    }
}
