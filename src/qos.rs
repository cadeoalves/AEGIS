//! Traffic Shaping & QoS renderer (Linux `tc`: CAKE / FQ-CoDel / HTB profiles).
//! Strict parameter validation prevents shell/command injection.
#![forbid(unsafe_code)]

use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct QosProfile {
    pub id: String,
    pub interface: String,
    pub qdisc: String, // "cake" | "fq_codel" | "htb"
    pub profile_kind: String, // "voip" | "videoconf" | "gaming" | "corporate" | "backup" | "guest" | "iot" | "custom"
    pub download_mbps: u32,
    pub upload_mbps: u32,
    pub enabled: bool,
}

impl QosProfile {
    pub fn render_tc_commands(&self) -> Result<Vec<String>, String> {
        if !self.interface.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) || self.interface.is_empty() {
            return Err("invalid interface name".into());
        }
        if self.upload_mbps == 0 || self.download_mbps == 0 {
            return Err("bandwidth limits must be > 0 Mbps".into());
        }
        let cmds = match self.qdisc.as_str() {
            "cake" => vec![
                format!("tc qdisc replace dev {} root cake bandwidth {}mbit diffserv4 nat", self.interface, self.upload_mbps),
            ],
            "fq_codel" => vec![
                format!("tc qdisc replace dev {} root fq_codel", self.interface),
            ],
            "htb" => vec![
                format!("tc qdisc replace dev {} root handle 1: htb default 20", self.interface),
                format!("tc class replace dev {} parent 1: classid 1:1 htb rate {}mbit ceil {}mbit", self.interface, self.upload_mbps, self.upload_mbps),
            ],
            _ => return Err("qdisc must be cake|fq_codel|htb".into()),
        };
        Ok(cmds)
    }

    pub fn to_json(&self) -> Value {
        let cmds = self.render_tc_commands().unwrap_or_default();
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("interface", Value::String(self.interface.clone())),
            ("qdisc", Value::String(self.qdisc.clone())),
            ("profile_kind", Value::String(self.profile_kind.clone())),
            ("download_mbps", Value::Number(self.download_mbps as f64)),
            ("upload_mbps", Value::Number(self.upload_mbps as f64)),
            ("enabled", Value::Bool(self.enabled)),
            ("tc_commands", Value::Array(cmds.into_iter().map(Value::String).collect())),
        ])
    }
}

#[derive(Debug, Clone, Default)]
pub struct QosState {
    pub profiles: Vec<QosProfile>,
}

impl QosState {
    pub fn upsert(&mut self, p: QosProfile) -> Result<(), String> {
        let _ = p.render_tc_commands()?;
        self.profiles.retain(|x| x.id != p.id);
        self.profiles.push(p);
        Ok(())
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        atomic_write_file(path, self.to_json().to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| e.to_string())
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else { return Self::default() };
        let Ok(v) = json::parse(&raw) else { return Self::default() };
        let mut st = Self::default();
        if let Some(Value::Array(arr)) = v.get("profiles") {
            for x in arr {
                if let (Some(id), Some(iface)) = (x.get_str("id"), x.get_str("interface")) {
                    st.profiles.push(QosProfile {
                        id: id.into(),
                        interface: iface.into(),
                        qdisc: x.get_str("qdisc").unwrap_or("cake").into(),
                        profile_kind: x.get_str("profile_kind").unwrap_or("corporate").into(),
                        download_mbps: x.get_u64("download_mbps").unwrap_or(100) as u32,
                        upload_mbps: x.get_u64("upload_mbps").unwrap_or(50) as u32,
                        enabled: x.get_bool("enabled").unwrap_or(true),
                    });
                }
            }
        }
        st
    }

    pub fn to_json(&self) -> Value {
        obj(vec![("profiles", Value::Array(self.profiles.iter().map(|p| p.to_json()).collect()))])
    }
}

pub fn default_qos_path() -> PathBuf {
    PathBuf::from("/var/lib/aegis/qos/state.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_cake_and_rejects_injection() {
        let p = QosProfile {
            id: "wan-cake".into(), interface: "eth0".into(), qdisc: "cake".into(),
            profile_kind: "voip".into(), download_mbps: 500, upload_mbps: 250, enabled: true,
        };
        assert!(p.render_tc_commands().unwrap()[0].contains("cake bandwidth 250mbit"));
        let bad = QosProfile { interface: "eth0;id".into(), ..p };
        assert!(bad.render_tc_commands().is_err());
    }
}
