//! Local Access Control (NAC: RADIUS/LDAP/AD/FreeIPA), Local Captive Portal (vouchers,
//! zero tracking, zero TLS interception), and Local Certificate Authority metadata.
#![forbid(unsafe_code)]

use crate::auth::{csprng_hex, now_epoch};
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Voucher {
    pub code: String,
    pub ttl_minutes: u64,
    pub max_mbps: u32,
    pub created_at: u64,
    pub expires_at: u64,
    pub used: bool,
}

#[derive(Debug, Clone)]
pub struct AccessControlState {
    pub radius_server: String,
    pub ldap_uri: String,
    pub ldap_base_dn: String,
    pub dot1x_enabled: bool,
    pub emergency_local_admin_always_enabled: bool,
    pub captive_enabled: bool,
    pub captive_interface: String,
    pub captive_terms_required: bool,
    pub walled_garden: Vec<String>,
    pub vouchers: Vec<Voucher>,
}

impl Default for AccessControlState {
    fn default() -> Self {
        Self {
            radius_server: String::new(),
            ldap_uri: String::new(),
            ldap_base_dn: String::new(),
            dot1x_enabled: false,
            emergency_local_admin_always_enabled: true, // Invariant: external IdP outage never locks out admin!
            captive_enabled: false,
            captive_interface: String::new(),
            captive_terms_required: true,
            walled_garden: Vec::new(),
            vouchers: Vec::new(),
        }
    }
}

impl AccessControlState {
    pub fn generate_voucher(&mut self, ttl_minutes: u64, max_mbps: u32) -> Result<Voucher, String> {
        let code = csprng_hex(5)?.to_ascii_uppercase();
        let now = now_epoch();
        let ttl = ttl_minutes.clamp(5, 60 * 24 * 30);
        let v = Voucher {
            code,
            ttl_minutes: ttl,
            max_mbps: max_mbps.clamp(1, 10_000),
            created_at: now,
            expires_at: now + ttl * 60,
            used: false,
        };
        self.vouchers.push(v.clone());
        Ok(v)
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        atomic_write_file(path, self.to_json().to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| e.to_string())
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else { return Self::default() };
        let Ok(v) = json::parse(&raw) else { return Self::default() };
        let mut st = Self::default();
        st.radius_server = v.get_str("radius_server").unwrap_or("").into();
        st.ldap_uri = v.get_str("ldap_uri").unwrap_or("").into();
        st.ldap_base_dn = v.get_str("ldap_base_dn").unwrap_or("").into();
        st.dot1x_enabled = v.get_bool("dot1x_enabled").unwrap_or(false);
        st.captive_enabled = v.get_bool("captive_enabled").unwrap_or(false);
        st.captive_interface = v.get_str("captive_interface").unwrap_or("").into();
        st.captive_terms_required = v.get_bool("captive_terms_required").unwrap_or(true);
        if let Some(Value::Array(arr)) = v.get("vouchers") {
            for x in arr {
                if let Some(c) = x.get_str("code") {
                    st.vouchers.push(Voucher {
                        code: c.into(),
                        ttl_minutes: x.get_u64("ttl_minutes").unwrap_or(60),
                        max_mbps: x.get_u64("max_mbps").unwrap_or(20) as u32,
                        created_at: x.get_u64("created_at").unwrap_or(0),
                        expires_at: x.get_u64("expires_at").unwrap_or(0),
                        used: x.get_bool("used").unwrap_or(false),
                    });
                }
            }
        }
        st
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("radius_server", Value::String(self.radius_server.clone())),
            ("ldap_uri", Value::String(self.ldap_uri.clone())),
            ("ldap_base_dn", Value::String(self.ldap_base_dn.clone())),
            ("dot1x_enabled", Value::Bool(self.dot1x_enabled)),
            ("emergency_local_admin_always_enabled", Value::Bool(true)),
            ("captive_enabled", Value::Bool(self.captive_enabled)),
            ("captive_interface", Value::String(self.captive_interface.clone())),
            ("captive_terms_required", Value::Bool(self.captive_terms_required)),
            ("zero_tracking", Value::Bool(true)),
            ("tls_interception", Value::Bool(false)),
            ("vouchers", Value::Array(self.vouchers.iter().map(|v| obj(vec![
                ("code", Value::String(v.code.clone())),
                ("ttl_minutes", Value::Number(v.ttl_minutes as f64)),
                ("max_mbps", Value::Number(v.max_mbps as f64)),
                ("created_at", Value::Number(v.created_at as f64)),
                ("expires_at", Value::Number(v.expires_at as f64)),
                ("used", Value::Bool(v.used)),
            ])).collect())),
        ])
    }
}

pub fn default_access_control_path() -> PathBuf {
    PathBuf::from("/var/lib/aegis/nac/state.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_csprng_voucher_with_safe_defaults() {
        let mut st = AccessControlState::default();
        let v = st.generate_voucher(120, 50).unwrap();
        assert_eq!(v.code.len(), 10);
        assert!(st.emergency_local_admin_always_enabled);
        assert_eq!(st.to_json().get_bool("tls_interception"), Some(false));
    }
}
