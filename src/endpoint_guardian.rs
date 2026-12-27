//! AEGIS Endpoint Guardian (Phase 19.4 Package G).
//! Transparent, consent-based endpoint posture enrollment, OS/update/security
//! inventory, quarantine status, and clean revocation/uninstallation.
#![forbid(unsafe_code)]

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_ENDPOINT_GUARDIAN_DIR: &str = "/var/lib/aegis/endpoint_guardian";
pub const DEFAULT_ENDPOINT_GUARDIAN_PATH: &str = "/var/lib/aegis/endpoint_guardian/state.json";
pub const LEGACY_ENDPOINT_GUARDIAN_PATH: &str = "/var/lib/aegis/endpoint_guardian.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforcementState {
    Pending,
    Applying,
    Applied,
    Failed,
    RollingBack,
    Released,
    Expired,
    ReconciliationRequired,
}

impl EnforcementState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applying => "applying",
            Self::Applied => "applied",
            Self::Failed => "failed",
            Self::RollingBack => "rolling_back",
            Self::Released => "released",
            Self::Expired => "expired",
            Self::ReconciliationRequired => "reconciliation_required",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "applying" => Self::Applying,
            "applied" => Self::Applied,
            "failed" => Self::Failed,
            "rolling_back" => Self::RollingBack,
            "released" => Self::Released,
            "expired" => Self::Expired,
            "reconciliation_required" => Self::ReconciliationRequired,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EndpointDevice {
    pub device_id: String,
    pub hostname: String,
    pub ip_addr: String,
    pub os_name: String,
    pub os_version: String,
    pub agent_version: String,
    pub disk_encrypted: bool,
    pub updates_pending: u32,
    pub quarantined: bool,
    pub quarantine_expires_at: Option<u64>,
    pub enforcement_state: EnforcementState,
    pub revoked: bool,
    pub last_seen: u64,
}

impl EndpointDevice {
    pub fn posture(&self) -> &'static str {
        if self.revoked {
            "revoked"
        } else if self.quarantined {
            "quarantined"
        } else if self.updates_pending > 0 || !self.disk_encrypted {
            "attention"
        } else {
            "compliant"
        }
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("device_id", Value::String(self.device_id.clone())),
            ("hostname", Value::String(self.hostname.clone())),
            ("ip_addr", Value::String(self.ip_addr.clone())),
            ("os_name", Value::String(self.os_name.clone())),
            ("os_version", Value::String(self.os_version.clone())),
            ("agent_version", Value::String(self.agent_version.clone())),
            ("disk_encrypted", Value::Bool(self.disk_encrypted)),
            ("updates_pending", Value::Number(self.updates_pending as f64)),
            ("quarantined", Value::Bool(self.quarantined)),
            ("quarantine_expires_at", self.quarantine_expires_at.map(|t| Value::Number(t as f64)).unwrap_or(Value::Null)),
            ("enforcement_state", Value::String(self.enforcement_state.as_str().into())),
            ("revoked", Value::Bool(self.revoked)),
            ("posture", Value::String(self.posture().into())),
            ("last_seen", Value::Number(self.last_seen as f64)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct EndpointGuardianState {
    pub devices: Vec<EndpointDevice>,
    pub enforcement_state: EnforcementState,
    pub nft_last_status: String,
    pub nft_last_error: String,
    pub nft_synced_at: Option<u64>,
}

impl Default for EndpointGuardianState {
    fn default() -> Self {
        Self {
            devices: Vec::new(),
            enforcement_state: EnforcementState::Released,
            nft_last_status: "released".into(),
            nft_last_error: String::new(),
            nft_synced_at: None,
        }
    }
}

impl EndpointGuardianState {
    pub fn enroll(&mut self, dev: EndpointDevice) -> Result<(), String> {
        if dev.device_id.is_empty() || !dev.device_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
            return Err("invalid device_id".into());
        }
        if !dev.ip_addr.is_empty() && dev.ip_addr.parse::<std::net::IpAddr>().is_err() {
            return Err("invalid ip_addr".into());
        }
        self.devices.retain(|d| d.device_id != dev.device_id);
        self.devices.push(dev);
        Ok(())
    }

    pub fn set_quarantine(&mut self, device_id: &str, q: bool, ip_addr: Option<&str>) -> Result<(), String> {
        self.set_quarantine_with_ttl(device_id, q, ip_addr, None)
    }

    pub fn set_quarantine_with_ttl(
        &mut self,
        device_id: &str,
        q: bool,
        ip_addr: Option<&str>,
        ttl_secs: Option<u64>,
    ) -> Result<(), String> {
        let d = self.devices.iter_mut().find(|x| x.device_id == device_id).ok_or_else(|| "device not found".to_string())?;
        if let Some(ip) = ip_addr {
            let trimmed = ip.trim();
            if !trimmed.is_empty() {
                trimmed.parse::<std::net::IpAddr>().map_err(|_| "invalid ip_addr".to_string())?;
                d.ip_addr = trimmed.to_string();
            }
        }
        d.quarantined = q;
        d.quarantine_expires_at = if q { ttl_secs.map(|s| now_epoch().saturating_add(s)) } else { None };
        d.enforcement_state = EnforcementState::Pending;
        self.enforcement_state = EnforcementState::Pending;
        self.nft_last_status = "pending".into();
        Ok(())
    }

    pub fn expire_quarantines(&mut self, now: u64) -> usize {
        let mut expired = 0usize;
        for d in &mut self.devices {
            if d.quarantined {
                if let Some(exp) = d.quarantine_expires_at {
                    if now >= exp {
                        d.quarantined = false;
                        d.quarantine_expires_at = None;
                        d.enforcement_state = EnforcementState::Expired;
                        expired += 1;
                    }
                }
            }
        }
        if expired > 0 {
            self.enforcement_state = EnforcementState::ReconciliationRequired;
            self.nft_last_status = "reconciliation_required".into();
        }
        expired
    }

    pub fn revoke(&mut self, device_id: &str) -> Result<(), String> {
        let d = self.devices.iter_mut().find(|x| x.device_id == device_id).ok_or_else(|| "device not found".to_string())?;
        d.revoked = true;
        d.quarantined = false;
        d.quarantine_expires_at = None;
        d.enforcement_state = EnforcementState::Released;
        Ok(())
    }

    pub fn desired_ips(&self) -> Result<(Vec<String>, Vec<String>), String> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for d in &self.devices {
            if d.quarantined && !d.revoked && !d.ip_addr.is_empty() {
                match d.ip_addr.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V4(ip)) => v4.push(ip.to_string()),
                    Ok(std::net::IpAddr::V6(ip)) => v6.push(ip.to_string()),
                    Err(_) => return Err(format!("invalid ip_addr for device {}", d.device_id)),
                }
            }
        }
        v4.sort();
        v4.dedup();
        v6.sort();
        v6.dedup();
        Ok((v4, v6))
    }

    pub fn render_nft_ruleset(&self) -> Result<String, String> {
        let (v4, v6) = self.desired_ips()?;
        let v4_elems = if v4.is_empty() { String::new() } else { format!("\n    elements = {{ {} }}", v4.join(", ")) };
        let v6_elems = if v6.is_empty() { String::new() } else { format!("\n    elements = {{ {} }}", v6.join(", ")) };
        Ok(format!(
            "table inet aegis_endpoint_guardian\ndelete table inet aegis_endpoint_guardian\ntable inet aegis_endpoint_guardian {{\n  set quarantined_v4 {{\n    type ipv4_addr\n    flags interval{v4_elems}\n  }}\n  set quarantined_v6 {{\n    type ipv6_addr\n    flags interval{v6_elems}\n  }}\n  chain forward {{\n    type filter hook forward priority filter - 5; policy accept;\n    ip saddr @quarantined_v4 counter drop\n    ip daddr @quarantined_v4 counter drop\n    ip6 saddr @quarantined_v6 counter drop\n    ip6 daddr @quarantined_v6 counter drop\n  }}\n}}\n"
        ))
    }

    pub fn sync_nft(&mut self) -> Result<String, String> {
        self.expire_quarantines(now_epoch());
        self.enforcement_state = EnforcementState::Applying;
        let ruleset = match self.render_nft_ruleset() {
            Ok(r) => r,
            Err(e) => {
                self.enforcement_state = EnforcementState::Failed;
                self.nft_last_status = "failed".into();
                self.nft_last_error = e.clone();
                return Err(e);
            }
        };
        let (v4, v6) = self.desired_ips()?;
        let any_quarantined = !v4.is_empty() || !v6.is_empty();
        match crate::firewall::FirewallEngine::run_nft(&ruleset, false) {
            Ok(()) => {
                let target_state = if any_quarantined { EnforcementState::Applied } else { EnforcementState::Released };
                self.enforcement_state = target_state;
                self.nft_last_status = target_state.as_str().into();
                self.nft_last_error.clear();
                self.nft_synced_at = Some(now_epoch());
                for d in &mut self.devices {
                    if d.quarantined && !d.revoked && !d.ip_addr.is_empty() {
                        d.enforcement_state = EnforcementState::Applied;
                    } else if d.enforcement_state != EnforcementState::Expired {
                        d.enforcement_state = EnforcementState::Released;
                    }
                }
                Ok(ruleset)
            }
            Err(e) => {
                let msg = e.to_string();
                self.enforcement_state = EnforcementState::Failed;
                self.nft_last_status = "failed".into();
                self.nft_last_error = msg.clone();
                for d in &mut self.devices {
                    if d.enforcement_state == EnforcementState::Pending {
                        d.enforcement_state = EnforcementState::Failed;
                    }
                }
                Err(msg)
            }
        }
    }

    pub fn reconcile_observed(&mut self, observed_v4: &[String], observed_v6: &[String]) -> EnforcementState {
        let Ok((mut want_v4, mut want_v6)) = self.desired_ips() else {
            self.enforcement_state = EnforcementState::Failed;
            self.nft_last_status = "failed".into();
            return self.enforcement_state;
        };
        let mut obs4 = observed_v4.to_vec();
        let mut obs6 = observed_v6.to_vec();
        want_v4.sort(); want_v6.sort();
        obs4.sort(); obs4.dedup();
        obs6.sort(); obs6.dedup();
        if want_v4 == obs4 && want_v6 == obs6 {
            let st = if want_v4.is_empty() && want_v6.is_empty() {
                EnforcementState::Released
            } else {
                EnforcementState::Applied
            };
            self.enforcement_state = st;
            self.nft_last_status = st.as_str().into();
            self.nft_last_error.clear();
        } else {
            self.enforcement_state = EnforcementState::ReconciliationRequired;
            self.nft_last_status = "reconciliation_required".into();
        }
        self.enforcement_state
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("consent_required", Value::Bool(true)),
            ("covert_monitoring", Value::Bool(false)),
            ("nft_table", Value::String("inet aegis_endpoint_guardian".into())),
            ("enforcement_state", Value::String(self.enforcement_state.as_str().into())),
            ("nft_last_status", Value::String(self.nft_last_status.clone())),
            ("nft_last_error", Value::String(self.nft_last_error.clone())),
            ("nft_synced_at", self.nft_synced_at.map(|t| Value::Number(t as f64)).unwrap_or(Value::Null)),
            ("total", Value::Number(self.devices.len() as f64)),
            ("devices", Value::Array(self.devices.iter().map(|d| d.to_json()).collect())),
        ])
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        atomic_write_file(path, self.to_json().to_json_string().as_bytes(), Some(0o640)).map_err(|e| e.to_string())
    }

    pub fn load_from(path: &Path) -> Self {
        let raw = fs::read_to_string(path)
            .or_else(|_| fs::read_to_string(LEGACY_ENDPOINT_GUARDIAN_PATH))
            .ok();
        let Some(raw) = raw else { return Self::default() };
        let Ok(v) = json::parse(&raw) else { return Self::default() };
        let mut st = Self::default();
        if let Some(es) = v.get_str("enforcement_state") {
            st.enforcement_state = EnforcementState::parse(es);
        } else if let Some(s) = v.get_str("nft_last_status") {
            st.enforcement_state = EnforcementState::parse(s);
        }
        if let Some(s) = v.get_str("nft_last_status") {
            st.nft_last_status = s.into();
        }
        if let Some(e) = v.get_str("nft_last_error") {
            st.nft_last_error = e.into();
        }
        st.nft_synced_at = v.get_u64("nft_synced_at");
        if let Some(arr) = v.get("devices").and_then(|x| x.as_array()) {
            for item in arr {
                let q = item.get_bool("quarantined").unwrap_or(false);
                st.devices.push(EndpointDevice {
                    device_id: item.get_str("device_id").unwrap_or("").into(),
                    hostname: item.get_str("hostname").unwrap_or("").into(),
                    ip_addr: item.get_str("ip_addr").unwrap_or("").into(),
                    os_name: item.get_str("os_name").unwrap_or("").into(),
                    os_version: item.get_str("os_version").unwrap_or("").into(),
                    agent_version: item.get_str("agent_version").unwrap_or("").into(),
                    disk_encrypted: item.get_bool("disk_encrypted").unwrap_or(false),
                    updates_pending: item.get_u64("updates_pending").unwrap_or(0) as u32,
                    quarantined: q,
                    quarantine_expires_at: item.get_u64("quarantine_expires_at"),
                    enforcement_state: item
                        .get_str("enforcement_state")
                        .map(EnforcementState::parse)
                        .unwrap_or(if q { EnforcementState::Pending } else { EnforcementState::Released }),
                    revoked: item.get_bool("revoked").unwrap_or(false),
                    last_seen: item.get_u64("last_seen").unwrap_or(now_epoch()),
                });
            }
        }
        st
    }
}

pub fn parse_nft_set_ips(nft_output: &str) -> Vec<String> {
    let mut ips = Vec::new();
    let mut in_elements = false;
    for line in nft_output.lines() {
        let t = line.trim();
        if t.contains("elements = {") {
            in_elements = true;
            if let Some(after) = t.split('{').nth(1) {
                for tok in after.trim_end_matches('}').split(',') {
                    let c = tok.trim();
                    if !c.is_empty() && c.parse::<std::net::IpAddr>().is_ok() {
                        ips.push(c.to_string());
                    }
                }
            }
            if t.contains('}') {
                in_elements = false;
            }
            continue;
        }
        if in_elements {
            for tok in t.trim_end_matches('}').split(',') {
                let c = tok.trim();
                if !c.is_empty() && c.parse::<std::net::IpAddr>().is_ok() {
                    ips.push(c.to_string());
                }
            }
            if t.contains('}') {
                in_elements = false;
            }
        }
    }
    ips.sort();
    ips.dedup();
    ips
}

pub fn default_endpoint_guardian_path() -> PathBuf {
    PathBuf::from(DEFAULT_ENDPOINT_GUARDIAN_PATH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_guardian_tracks_posture_quarantine_and_revocation() {
        let mut st = EndpointGuardianState::default();
        st.enroll(EndpointDevice {
            device_id: "ep-01".into(), hostname: "qa-ws-01".into(), ip_addr: "10.200.10.55".into(),
            os_name: "Debian".into(), os_version: "13".into(), agent_version: "0.8.0-rc.7".into(),
            disk_encrypted: true, updates_pending: 0, quarantined: false, quarantine_expires_at: None,
            enforcement_state: EnforcementState::Released, revoked: false, last_seen: 100,
        }).unwrap();
        assert_eq!(st.devices[0].posture(), "compliant");
        st.set_quarantine("ep-01", true, None).unwrap();
        assert_eq!(st.devices[0].posture(), "quarantined");
        assert_eq!(st.enforcement_state, EnforcementState::Pending);
        let nft = st.render_nft_ruleset().unwrap();
        assert!(nft.contains("table inet aegis_endpoint_guardian"));
        assert!(nft.contains("10.200.10.55"));
        assert!(nft.contains("counter drop"));
        assert_eq!(st.reconcile_observed(&["10.200.10.55".into()], &[]), EnforcementState::Applied);
        assert_eq!(st.reconcile_observed(&[], &[]), EnforcementState::ReconciliationRequired);
        st.revoke("ep-01").unwrap();
        assert_eq!(st.devices[0].posture(), "revoked");
        let nft_after = st.render_nft_ruleset().unwrap();
        assert!(!nft_after.contains("10.200.10.55"));
        assert_eq!(st.reconcile_observed(&[], &[]), EnforcementState::Released);
    }

    #[test]
    fn endpoint_guardian_persists_atomically_and_expires_quarantine() {
        let dir = std::env::temp_dir().join(format!("aegis-eg-test-{}", now_epoch()));
        let p = dir.join("state.json");
        let mut st = EndpointGuardianState::default();
        st.enroll(EndpointDevice {
            device_id: "ep-exp".into(), hostname: "qa-ws-02".into(), ip_addr: "10.200.10.88".into(),
            os_name: "Debian".into(), os_version: "13".into(), agent_version: "0.8.0-rc.7".into(),
            disk_encrypted: true, updates_pending: 0, quarantined: true, quarantine_expires_at: Some(1000),
            enforcement_state: EnforcementState::Applied, revoked: false, last_seen: 900,
        }).unwrap();
        st.save_to(&p).unwrap();
        let mut loaded = EndpointGuardianState::load_from(&p);
        assert_eq!(loaded.devices.len(), 1);
        assert_eq!(loaded.expire_quarantines(1005), 1);
        assert!(!loaded.devices[0].quarantined);
        assert_eq!(loaded.devices[0].enforcement_state, EnforcementState::Expired);
        assert_eq!(loaded.enforcement_state, EnforcementState::ReconciliationRequired);
        let parsed = parse_nft_set_ips("elements = { 10.200.10.55, 10.200.10.88 }");
        assert_eq!(parsed, vec!["10.200.10.55", "10.200.10.88"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
