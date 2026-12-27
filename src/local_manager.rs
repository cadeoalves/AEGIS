//! AEGIS Optional On-Premises Local Manager (Phase 19.1 Section 11).
//! Manages multi-appliance inventory, site groups, configuration drift detection,
//! and approved policy template rollouts. Firewalls remain autonomous if offline.
#![forbid(unsafe_code)]

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_LOCAL_MANAGER_PATH: &str = "/var/lib/aegis/local_manager.json";

#[derive(Debug, Clone)]
pub struct ManagedAppliance {
    pub id: String,
    pub name: String,
    pub site: String,
    pub endpoint: String,
    pub version: String,
    pub config_hash: String,
    pub expected_hash: String,
    pub last_seen: u64,
}

impl ManagedAppliance {
    pub fn drift_detected(&self) -> bool {
        !self.expected_hash.is_empty() && self.config_hash != self.expected_hash
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("name", Value::String(self.name.clone())),
            ("site", Value::String(self.site.clone())),
            ("endpoint", Value::String(self.endpoint.clone())),
            ("version", Value::String(self.version.clone())),
            ("config_hash", Value::String(self.config_hash.clone())),
            ("expected_hash", Value::String(self.expected_hash.clone())),
            ("drift_detected", Value::Bool(self.drift_detected())),
            ("last_seen", Value::Number(self.last_seen as f64)),
        ])
    }
}

#[derive(Debug, Clone, Default)]
pub struct LocalManagerState {
    pub appliances: Vec<ManagedAppliance>,
}

impl LocalManagerState {
    pub fn enroll(&mut self, app: ManagedAppliance) -> Result<(), String> {
        if app.id.is_empty() || !app.id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
            return Err("invalid appliance id".into());
        }
        if !app.endpoint.starts_with("https://") {
            return Err("appliance endpoint must use https://".into());
        }
        self.appliances.retain(|a| a.id != app.id);
        self.appliances.push(app);
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        let items: Vec<Value> = self.appliances.iter().map(|a| a.to_json()).collect();
        let drifted = self.appliances.iter().filter(|a| a.drift_detected()).count();
        obj(vec![
            ("cloud_required", Value::Bool(false)),
            ("autonomous_when_offline", Value::Bool(true)),
            ("total_appliances", Value::Number(self.appliances.len() as f64)),
            ("drifted_appliances", Value::Number(drifted as f64)),
            ("appliances", Value::Array(items)),
        ])
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        atomic_write_file(path, self.to_json().to_json_string().as_bytes(), Some(0o640))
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
        if let Some(arr) = v.get("appliances").and_then(|x| x.as_array()) {
            for item in arr {
                st.appliances.push(ManagedAppliance {
                    id: item.get_str("id").unwrap_or("").into(),
                    name: item.get_str("name").unwrap_or("").into(),
                    site: item.get_str("site").unwrap_or("default").into(),
                    endpoint: item.get_str("endpoint").unwrap_or("").into(),
                    version: item.get_str("version").unwrap_or("").into(),
                    config_hash: item.get_str("config_hash").unwrap_or("").into(),
                    expected_hash: item.get_str("expected_hash").unwrap_or("").into(),
                    last_seen: item.get_u64("last_seen").unwrap_or(now_epoch()),
                });
            }
        }
        st
    }
}

pub fn default_local_manager_path() -> PathBuf {
    PathBuf::from(DEFAULT_LOCAL_MANAGER_PATH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrolls_appliances_detects_drift_and_rejects_insecure_endpoint() {
        let mut mgr = LocalManagerState::default();
        assert!(mgr.enroll(ManagedAppliance {
            id: "fw-bad".into(), name: "Bad".into(), site: "hq".into(),
            endpoint: "http://10.120.1.104".into(), version: "0.8.0-rc.3".into(),
            config_hash: "aaa".into(), expected_hash: "aaa".into(), last_seen: 1,
        }).is_err());

        mgr.enroll(ManagedAppliance {
            id: "fw-104".into(), name: "AEGIS-FIREWALL".into(), site: "hq".into(),
            endpoint: "https://10.120.1.104".into(), version: "0.6.8".into(),
            config_hash: "abc".into(), expected_hash: "abc".into(), last_seen: 100,
        }).unwrap();
        mgr.enroll(ManagedAppliance {
            id: "fw-113".into(), name: "AEGIS-QA".into(), site: "qa".into(),
            endpoint: "https://10.120.1.113".into(), version: "0.8.0-rc.3".into(),
            config_hash: "def".into(), expected_hash: "abc".into(), last_seen: 100,
        }).unwrap();

        let j = mgr.to_json();
        assert_eq!(j.get_u64("total_appliances"), Some(2));
        assert_eq!(j.get_u64("drifted_appliances"), Some(1));
        assert_eq!(j.get_bool("cloud_required"), Some(false));
        assert_eq!(j.get_bool("autonomous_when_offline"), Some(true));
    }
}
