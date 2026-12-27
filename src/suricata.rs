//! IDS/IPS Suricata integration (Phase 13 completion).
//! - Defaults to passive `IDS` mode for safety; `IPS` inline requires explicit enablement.
//! - Parses real Suricata EVE JSON logs; never fabricates alerts or threats.
#![forbid(unsafe_code)]

use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdsMode {
    Disabled,
    Ids,
    Ips,
}

impl IdsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            IdsMode::Disabled => "disabled",
            IdsMode::Ids => "ids",
            IdsMode::Ips => "ips",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disabled" | "off" => Some(IdsMode::Disabled),
            "ids" | "passive" => Some(IdsMode::Ids),
            "ips" | "inline" => Some(IdsMode::Ips),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SuricataConfig {
    pub mode: IdsMode,
    pub interface: String,
    pub home_net: String,
    pub nfqueue_id: u16,
    pub eve_log_path: PathBuf,
    pub custom_rules_path: PathBuf,
    pub emerging_threats_enabled: bool,
    pub suppress_sids: Vec<u64>,
    pub custom_rules: Vec<String>,
}

impl Default for SuricataConfig {
    fn default() -> Self {
        Self {
            mode: IdsMode::Ids, // Safe initial profile
            interface: "ens18".into(),
            home_net: "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]".into(),
            nfqueue_id: 0,
            eve_log_path: PathBuf::from("/var/log/suricata/eve.json"),
            custom_rules_path: PathBuf::from("/var/lib/aegis/suricata/aegis-custom.rules"),
            emerging_threats_enabled: false,
            suppress_sids: Vec::new(),
            custom_rules: Vec::new(),
        }
    }
}

impl SuricataConfig {
    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(v) = json::parse(&raw) else {
            return Self::default();
        };
        let mut c = Self::default();
        if let Some(m) = v.get_str("mode").and_then(IdsMode::parse) {
            c.mode = m;
        }
        if let Some(i) = v.get_str("interface") {
            if is_safe_iface(i) {
                c.interface = i.into();
            }
        }
        if let Some(h) = v.get_str("home_net") {
            c.home_net = h.into();
        }
        if let Some(q) = v.get_u64("nfqueue_id") {
            c.nfqueue_id = q.min(65535) as u16;
        }
        c.emerging_threats_enabled = v.get_bool("emerging_threats_enabled").unwrap_or(false);
        if let Some(Value::Array(arr)) = v.get("suppress_sids") {
            c.suppress_sids = arr.iter().filter_map(|x| x.as_u64()).collect();
        }
        if let Some(Value::Array(arr)) = v.get("custom_rules") {
            c.custom_rules = arr
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect();
        }
        c
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        atomic_write_file(path, self.to_json().to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| e.to_string())
    }

    pub fn to_json(&self) -> Value {
        let binary_present = Command::new("which")
            .arg("suricata")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let service_active = Command::new("systemctl")
            .args(["is-active", "--quiet", "suricata"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let alerts = read_eve_alerts(&self.eve_log_path, 50);
        obj(vec![
            ("mode", Value::String(self.mode.as_str().into())),
            ("interface", Value::String(self.interface.clone())),
            ("home_net", Value::String(self.home_net.clone())),
            ("nfqueue_id", Value::Number(self.nfqueue_id as f64)),
            ("eve_log_path", Value::String(self.eve_log_path.to_string_lossy().into())),
            ("emerging_threats_enabled", Value::Bool(self.emerging_threats_enabled)),
            ("suppress_sids", Value::Array(self.suppress_sids.iter().map(|s| Value::Number(*s as f64)).collect())),
            ("custom_rules", Value::Array(self.custom_rules.iter().map(|r| Value::String(r.clone())).collect())),
            ("binary_installed", Value::Bool(binary_present)),
            ("service_active", Value::Bool(service_active)),
            ("alert_count", Value::Number(alerts.len() as f64)),
            ("recent_alerts", Value::Array(alerts)),
        ])
    }

    pub fn render_yaml(&self) -> String {
        let capture = if self.mode == IdsMode::Ips {
            format!("nfq:\n  mode: accept\n  fail-open: yes\n  route-queue: {}", self.nfqueue_id)
        } else {
            format!("af-packet:\n  - interface: {}\n    cluster-id: 99\n    cluster-type: cluster_flow\n    defrag: yes", self.interface)
        };
        format!(
            "%YAML 1.1\n---\n# Managed by AEGIS Firewall (mode={})\nvars:\n  address-groups:\n    HOME_NET: \"{}\"\n    EXTERNAL_NET: \"!$HOME_NET\"\n{}\noutputs:\n  - eve-log:\n      enabled: yes\n      filetype: regular\n      filename: {}\n      types:\n        - alert:\n            tagged-packets: yes\n        - dns\n        - tls\n        - flow\nrule-files:\n  - {}\n",
            self.mode.as_str(),
            self.home_net.replace('"', ""),
            capture,
            self.eve_log_path.to_string_lossy(),
            self.custom_rules_path.to_string_lossy()
        )
    }

    pub fn validate_custom_rule(rule: &str) -> Result<(), String> {
        let t = rule.trim();
        if t.is_empty() || t.len() > 2048 || t.contains('\n') || t.contains('\r') {
            return Err("invalid rule syntax or newline injection".into());
        }
        let ok_action = ["alert ", "drop ", "reject ", "pass "]
            .iter()
            .any(|p| t.starts_with(p));
        if !ok_action || !t.contains("sid:") {
            return Err("rule must start with alert|drop|reject|pass and include sid:".into());
        }
        Ok(())
    }
}

fn is_safe_iface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 16
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Parse real Suricata EVE JSON lines returning only `event_type == "alert"` entries.
pub fn read_eve_alerts(path: &Path, limit: usize) -> Vec<Value> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines().rev() {
        if out.len() >= limit {
            break;
        }
        if let Ok(v) = json::parse(line.trim()) {
            if v.get_str("event_type") == Some("alert") {
                let alert = v.get("alert");
                out.push(obj(vec![
                    ("timestamp", v.get("timestamp").cloned().unwrap_or(Value::Null)),
                    ("src_ip", v.get("src_ip").cloned().unwrap_or(Value::Null)),
                    ("dest_ip", v.get("dest_ip").cloned().unwrap_or(Value::Null)),
                    ("proto", v.get("proto").cloned().unwrap_or(Value::Null)),
                    ("signature", alert.and_then(|a| a.get("signature")).cloned().unwrap_or(Value::Null)),
                    ("severity", alert.and_then(|a| a.get("severity")).cloned().unwrap_or(Value::Number(0.0))),
                    ("sid", alert.and_then(|a| a.get("signature_id")).cloned().unwrap_or(Value::Number(0.0))),
                ]));
            }
        }
    }
    out
}

pub fn default_ids_config_path() -> PathBuf {
    PathBuf::from("/var/lib/aegis/suricata/config.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_safe_ids_and_ips_yaml() {
        let mut c = SuricataConfig::default();
        assert_eq!(c.mode, IdsMode::Ids);
        assert!(c.render_yaml().contains("af-packet:"));
        c.mode = IdsMode::Ips;
        assert!(c.render_yaml().contains("nfq:"));
    }

    #[test]
    fn validates_custom_rules_and_blocks_injection() {
        assert!(SuricataConfig::validate_custom_rule("alert dns any any -> any any (msg:\"test\"; sid:1000001; rev:1;)").is_ok());
        assert!(SuricataConfig::validate_custom_rule("alert tcp any any -> any any (msg:\"x\"; sid:1;)\nexec").is_err());
        assert!(SuricataConfig::validate_custom_rule("exec /bin/sh").is_err());
    }

    #[test]
    fn parses_real_eve_json_alerts_only() {
        let dir = std::env::temp_dir().join("aegis-eve-test.json");
        let sample = "{\"event_type\":\"flow\"}\n{\"event_type\":\"alert\",\"timestamp\":\"2026-12-20T00:00:00Z\",\"src_ip\":\"10.0.0.2\",\"dest_ip\":\"198.51.100.1\",\"proto\":\"TCP\",\"alert\":{\"signature\":\"ET TEST\",\"severity\":2,\"signature_id\":2000001}}\n";
        fs::write(&dir, sample).unwrap();
        let alerts = read_eve_alerts(&dir, 10);
        let _ = fs::remove_file(&dir);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].get_str("signature"), Some("ET TEST"));
    }
}
