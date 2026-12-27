//! VPN Manager (WireGuard native config + IPsec/OpenVPN structural integration).
//! Delegates all cryptography to consolidated system tools (`wg` / `strongswan` / `openvpn`).
#![forbid(unsafe_code)]

use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct VpnPeer {
    pub name: String,
    pub public_key: String,
    pub allowed_ips: String,
    pub endpoint: String,
    pub enabled: bool,
}

impl VpnPeer {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("name", Value::String(self.name.clone())),
            ("public_key", Value::String(self.public_key.clone())),
            ("allowed_ips", Value::String(self.allowed_ips.clone())),
            ("endpoint", Value::String(self.endpoint.clone())),
            ("enabled", Value::Bool(self.enabled)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct VpnState {
    pub interface: String,
    pub listen_port: u16,
    pub address: String,
    pub dns: String,
    pub peers: Vec<VpnPeer>,
}

impl Default for VpnState {
    fn default() -> Self {
        Self {
            interface: "wg0".into(),
            listen_port: 51820,
            address: "10.254.0.1/24".into(),
            dns: "10.254.0.1".into(),
            peers: Vec::new(),
        }
    }
}

impl VpnState {
    pub fn add_peer(&mut self, name: &str, pubkey: &str, allowed_ips: &str, endpoint: &str) -> Result<(), String> {
        if name.is_empty() || pubkey.is_empty() || allowed_ips.is_empty() {
            return Err("name, public_key and allowed_ips are required".into());
        }
        if pubkey.contains('\n') || allowed_ips.contains('\n') || endpoint.contains('\n') {
            return Err("newline injection rejected".into());
        }
        self.peers.retain(|p| p.name != name);
        self.peers.push(VpnPeer {
            name: name.into(),
            public_key: pubkey.into(),
            allowed_ips: allowed_ips.into(),
            endpoint: endpoint.into(),
            enabled: true,
        });
        Ok(())
    }

    pub fn render_wireguard_conf(&self) -> String {
        let mut s = format!(
            "# Managed by AEGIS VPN Manager (never commit private keys)\n[Interface]\nAddress = {}\nListenPort = {}\n# PrivateKey stored separately in /etc/wireguard/{}.key (0600)\n",
            self.address, self.listen_port, self.interface
        );
        for p in self.peers.iter().filter(|p| p.enabled) {
            s.push_str(&format!("\n[Peer]\n# {}\nPublicKey = {}\nAllowedIPs = {}\n", p.name, p.public_key, p.allowed_ips));
            if !p.endpoint.is_empty() {
                s.push_str(&format!("Endpoint = {}\n", p.endpoint));
            }
        }
        s
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        atomic_write_file(path, self.to_json().to_json_string().as_bytes(), Some(0o600))
            .map_err(|e| e.to_string())
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(v) = json::parse(&raw) else {
            return Self::default();
        };
        let mut st = Self::default();
        if let Some(a) = v.get_str("address") { st.address = a.into(); }
        if let Some(p) = v.get_u64("listen_port") { st.listen_port = p.min(65535) as u16; }
        if let Some(Value::Array(arr)) = v.get("peers") {
            for item in arr {
                if let (Some(n), Some(pk), Some(ai)) = (item.get_str("name"), item.get_str("public_key"), item.get_str("allowed_ips")) {
                    st.peers.push(VpnPeer {
                        name: n.into(),
                        public_key: pk.into(),
                        allowed_ips: ai.into(),
                        endpoint: item.get_str("endpoint").unwrap_or("").into(),
                        enabled: item.get_bool("enabled").unwrap_or(true),
                    });
                }
            }
        }
        st
    }

    pub fn to_json(&self) -> Value {
        let has_wg = Command::new("which").arg("wg").output().map(|o| o.status.success()).unwrap_or(false);
        let has_ipsec = Command::new("which").arg("ipsec").output().map(|o| o.status.success()).unwrap_or(false);
        let has_ovpn = Command::new("which").arg("openvpn").output().map(|o| o.status.success()).unwrap_or(false);
        obj(vec![
            ("interface", Value::String(self.interface.clone())),
            ("listen_port", Value::Number(self.listen_port as f64)),
            ("address", Value::String(self.address.clone())),
            ("dns", Value::String(self.dns.clone())),
            ("peers", Value::Array(self.peers.iter().map(|p| p.to_json()).collect())),
            ("wireguard_installed", Value::Bool(has_wg)),
            ("ipsec_installed", Value::Bool(has_ipsec)),
            ("openvpn_installed", Value::Bool(has_ovpn)),
        ])
    }
}

pub fn default_vpn_state_path() -> PathBuf {
    PathBuf::from("/var/lib/aegis/vpn/state.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_wireguard_config_and_rejects_injection() {
        let mut v = VpnState::default();
        v.add_peer("branch-01", "PUBKEY=", "10.254.0.2/32", "198.51.100.5:51820").unwrap();
        assert!(v.render_wireguard_conf().contains("[Peer]"));
        assert!(v.add_peer("evil", "PUB\nPostUp = id", "10.0.0.1/32", "").is_err());
    }
}
