//! Intelligent Multi-WAN & Local SD-WAN engine (zero cloud controller required).
//! Deterministic health scoring, hysteresis, cooldown, SLA profiles, and PBR.
#![forbid(unsafe_code)]

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct WanLink {
    pub id: String,
    pub interface: String,
    pub mode: String, // "dhcp" | "static" | "pppoe"
    pub gateway: String,
    pub ipv6_enabled: bool,
    pub vlan_id: Option<u16>,
    pub mtu: u16,
    pub mss_clamp: Option<u16>,
    pub weight: u8,
    pub priority: u8,
    pub monitors: Vec<String>,
    pub latency_ms: f64,
    pub jitter_ms: f64,
    pub packet_loss_pct: f64,
    pub up: bool,
    pub enabled: bool,
}

impl WanLink {
    /// Deterministic link quality score (0.0 = down, 100.0 = ideal).
    /// Never requires AI or external cloud controller.
    pub fn quality_score(&self) -> f64 {
        if !self.enabled || !self.up || self.packet_loss_pct >= 100.0 {
            return 0.0;
        }
        let loss_pen = self.packet_loss_pct * 2.5;
        let lat_pen = (self.latency_ms / 10.0).min(30.0);
        let jit_pen = (self.jitter_ms / 2.0).min(20.0);
        (100.0 - loss_pen - lat_pen - jit_pen).clamp(0.0, 100.0)
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("interface", Value::String(self.interface.clone())),
            ("mode", Value::String(self.mode.clone())),
            ("gateway", Value::String(self.gateway.clone())),
            ("ipv6_enabled", Value::Bool(self.ipv6_enabled)),
            ("vlan_id", self.vlan_id.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
            ("mtu", Value::Number(self.mtu as f64)),
            ("mss_clamp", self.mss_clamp.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
            ("weight", Value::Number(self.weight as f64)),
            ("priority", Value::Number(self.priority as f64)),
            ("monitors", Value::Array(self.monitors.iter().cloned().map(Value::String).collect())),
            ("latency_ms", Value::Number(self.latency_ms)),
            ("jitter_ms", Value::Number(self.jitter_ms)),
            ("packet_loss_pct", Value::Number(self.packet_loss_pct)),
            ("up", Value::Bool(self.up)),
            ("enabled", Value::Bool(self.enabled)),
            ("quality_score", Value::Number(self.quality_score())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct SdWanPolicy {
    pub id: String,
    pub match_kind: String, // "app" | "ip" | "vlan" | "port" | "group"
    pub match_value: String,
    pub sla_profile: String, // "low_jitter" | "max_bandwidth" | "primary" | "backup"
    pub preferred_wan: String,
    pub max_latency_ms: f64,
    pub max_jitter_ms: f64,
    pub max_loss_pct: f64,
    pub schedule: String,
    pub enabled: bool,
}

impl SdWanPolicy {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("match_kind", Value::String(self.match_kind.clone())),
            ("match_value", Value::String(self.match_value.clone())),
            ("sla_profile", Value::String(self.sla_profile.clone())),
            ("preferred_wan", Value::String(self.preferred_wan.clone())),
            ("max_latency_ms", Value::Number(self.max_latency_ms)),
            ("max_jitter_ms", Value::Number(self.max_jitter_ms)),
            ("max_loss_pct", Value::Number(self.max_loss_pct)),
            ("schedule", Value::String(self.schedule.clone())),
            ("enabled", Value::Bool(self.enabled)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct SdWanDecision {
    pub timestamp: u64,
    pub policy_id: String,
    pub selected_wan: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct MultiWanState {
    pub links: Vec<WanLink>,
    pub policies: Vec<SdWanPolicy>,
    pub active_wan: Option<String>,
    pub cooldown_secs: u64,
    pub hysteresis_margin: f64,
    pub last_switch_at: u64,
    pub decisions: Vec<SdWanDecision>,
}

impl Default for MultiWanState {
    fn default() -> Self {
        Self {
            links: Vec::new(),
            policies: Vec::new(),
            active_wan: None,
            cooldown_secs: 30,
            hysteresis_margin: 8.0,
            last_switch_at: 0,
            decisions: Vec::new(),
        }
    }
}

fn safe_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl MultiWanState {
    pub fn upsert_link(&mut self, link: WanLink) -> Result<(), String> {
        if !safe_id(&link.id) || !safe_id(&link.interface) {
            return Err("invalid link id or interface name".into());
        }
        if !matches!(link.mode.as_str(), "dhcp" | "static" | "pppoe") {
            return Err("mode must be dhcp|static|pppoe".into());
        }
        if !(576..=9216).contains(&link.mtu) {
            return Err("mtu must be between 576 and 9216".into());
        }
        self.links.retain(|l| l.id != link.id);
        self.links.push(link);
        Ok(())
    }

    pub fn upsert_policy(&mut self, pol: SdWanPolicy) -> Result<(), String> {
        if !safe_id(&pol.id) || pol.match_value.trim().is_empty() || pol.match_value.contains('\n') {
            return Err("invalid SD-WAN policy".into());
        }
        self.policies.retain(|p| p.id != pol.id);
        self.policies.push(pol);
        Ok(())
    }

    /// Deterministically select the best WAN for a policy (with SLA + failover).
    pub fn select_wan_for_policy(&self, policy: &SdWanPolicy) -> Option<(String, String)> {
        let mut eligible: Vec<&WanLink> = self
            .links
            .iter()
            .filter(|l| {
                l.enabled
                    && l.up
                    && l.latency_ms <= policy.max_latency_ms
                    && l.jitter_ms <= policy.max_jitter_ms
                    && l.packet_loss_pct <= policy.max_loss_pct
            })
            .collect();
        if eligible.is_empty() {
            // Fallback to any up link sorted by quality score (never fail blackhole if healthy link exists).
            eligible = self.links.iter().filter(|l| l.enabled && l.up).collect();
        }
        if eligible.is_empty() {
            return None;
        }
        if policy.sla_profile == "low_jitter" {
            eligible.sort_by(|a, b| a.jitter_ms.partial_cmp(&b.jitter_ms).unwrap_or(std::cmp::Ordering::Equal));
            let best = eligible[0];
            return Some((best.id.clone(), format!("lowest jitter ({:.2}ms)", best.jitter_ms)));
        }
        if let Some(pref) = eligible.iter().find(|l| l.id == policy.preferred_wan) {
            return Some((pref.id.clone(), "preferred WAN meets SLA".into()));
        }
        eligible.sort_by(|a, b| {
            b.quality_score()
                .partial_cmp(&a.quality_score())
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.priority.cmp(&b.priority))
        });
        let best = eligible[0];
        Some((best.id.clone(), format!("highest deterministic score ({:.1})", best.quality_score())))
    }

    /// Evaluate active primary WAN failover with hysteresis and cooldown.
    pub fn evaluate_failover(&mut self, now: u64) -> Option<String> {
        let mut candidates: Vec<&WanLink> = self.links.iter().filter(|l| l.enabled && l.up).collect();
        if candidates.is_empty() {
            self.active_wan = None;
            return None;
        }
        candidates.sort_by(|a, b| {
            b.quality_score()
                .partial_cmp(&a.quality_score())
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.priority.cmp(&b.priority))
        });
        let best = candidates[0];
        let best_id = best.id.clone();
        let best_score = best.quality_score();
        match self.active_wan.clone() {
            None => {
                self.active_wan = Some(best_id.clone());
                self.last_switch_at = now;
                self.decisions.push(SdWanDecision {
                    timestamp: now,
                    policy_id: "default".into(),
                    selected_wan: best_id.clone(),
                    reason: format!("initial selection (score={best_score:.1})"),
                });
                Some(best_id)
            }
            Some(cur_id) if cur_id == best_id => None,
            Some(cur_id) => {
                let cur_link = self.links.iter().find(|l| l.id == cur_id);
                let cur_down = cur_link.map(|l| !l.enabled || !l.up).unwrap_or(true);
                let cur_score = cur_link.map(|l| l.quality_score()).unwrap_or(0.0);
                let cooldown_ok = now.saturating_sub(self.last_switch_at) >= self.cooldown_secs;
                if cur_down || (cooldown_ok && best_score >= cur_score + self.hysteresis_margin) {
                    self.active_wan = Some(best_id.clone());
                    self.last_switch_at = now;
                    self.decisions.push(SdWanDecision {
                        timestamp: now,
                        policy_id: "default".into(),
                        selected_wan: best_id.clone(),
                        reason: if cur_down {
                            format!("failover from down link {cur_id} -> {best_id}")
                        } else {
                            format!("score improvement {cur_score:.1} -> {best_score:.1} (hysteresis satisfied)")
                        },
                    });
                    if self.decisions.len() > 100 {
                        self.decisions.remove(0);
                    }
                    Some(best_id)
                } else {
                    None
                }
            }
        }
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        atomic_write_file(path, self.to_json().to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| e.to_string())
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else { return Self::default() };
        let Ok(v) = json::parse(&raw) else { return Self::default() };
        let mut st = Self::default();
        st.active_wan = v.get_str("active_wan").map(str::to_string);
        st.cooldown_secs = v.get_u64("cooldown_secs").unwrap_or(30);
        if let Some(Value::Array(arr)) = v.get("links") {
            for x in arr {
                if let (Some(id), Some(iface)) = (x.get_str("id"), x.get_str("interface")) {
                    st.links.push(WanLink {
                        id: id.into(),
                        interface: iface.into(),
                        mode: x.get_str("mode").unwrap_or("dhcp").into(),
                        gateway: x.get_str("gateway").unwrap_or("").into(),
                        ipv6_enabled: x.get_bool("ipv6_enabled").unwrap_or(false),
                        vlan_id: x.get_u64("vlan_id").map(|n| n as u16),
                        mtu: x.get_u64("mtu").unwrap_or(1500) as u16,
                        mss_clamp: x.get_u64("mss_clamp").map(|n| n as u16),
                        weight: x.get_u64("weight").unwrap_or(1) as u8,
                        priority: x.get_u64("priority").unwrap_or(10) as u8,
                        monitors: x.get("monitors").and_then(|m| m.as_array()).map(|a| a.iter().filter_map(|i| i.as_str().map(str::to_string)).collect()).unwrap_or_default(),
                        latency_ms: x.get("latency_ms").and_then(|n| n.as_f64()).unwrap_or(0.0),
                        jitter_ms: x.get("jitter_ms").and_then(|n| n.as_f64()).unwrap_or(0.0),
                        packet_loss_pct: x.get("packet_loss_pct").and_then(|n| n.as_f64()).unwrap_or(0.0),
                        up: x.get_bool("up").unwrap_or(false),
                        enabled: x.get_bool("enabled").unwrap_or(true),
                    });
                }
            }
        }
        if let Some(Value::Array(arr)) = v.get("policies") {
            for x in arr {
                if let Some(id) = x.get_str("id") {
                    st.policies.push(SdWanPolicy {
                        id: id.into(),
                        match_kind: x.get_str("match_kind").unwrap_or("ip").into(),
                        match_value: x.get_str("match_value").unwrap_or("").into(),
                        sla_profile: x.get_str("sla_profile").unwrap_or("primary").into(),
                        preferred_wan: x.get_str("preferred_wan").unwrap_or("").into(),
                        max_latency_ms: x.get("max_latency_ms").and_then(|n| n.as_f64()).unwrap_or(200.0),
                        max_jitter_ms: x.get("max_jitter_ms").and_then(|n| n.as_f64()).unwrap_or(50.0),
                        max_loss_pct: x.get("max_loss_pct").and_then(|n| n.as_f64()).unwrap_or(5.0),
                        schedule: x.get_str("schedule").unwrap_or("always").into(),
                        enabled: x.get_bool("enabled").unwrap_or(true),
                    });
                }
            }
        }
        st
    }

    pub fn to_json(&self) -> Value {
        let now = now_epoch();
        let active_policy_decisions: Vec<Value> = self
            .policies
            .iter()
            .filter(|p| p.enabled)
            .map(|p| match self.select_wan_for_policy(p) {
                Some((wan, reason)) => obj(vec![
                    ("policy_id", Value::String(p.id.clone())),
                    ("selected_wan", Value::String(wan)),
                    ("reason", Value::String(reason)),
                ]),
                None => obj(vec![
                    ("policy_id", Value::String(p.id.clone())),
                    ("selected_wan", Value::Null),
                    ("reason", Value::String("no healthy WAN available".into())),
                ]),
            })
            .collect();
        obj(vec![
            ("cloud_controller_required", Value::Bool(false)),
            ("active_wan", self.active_wan.as_ref().map(|s| Value::String(s.clone())).unwrap_or(Value::Null)),
            ("cooldown_secs", Value::Number(self.cooldown_secs as f64)),
            ("hysteresis_margin", Value::Number(self.hysteresis_margin)),
            ("links", Value::Array(self.links.iter().map(|l| l.to_json()).collect())),
            ("policies", Value::Array(self.policies.iter().map(|p| p.to_json()).collect())),
            ("policy_decisions", Value::Array(active_policy_decisions)),
            ("decisions", Value::Array(self.decisions.iter().rev().take(25).map(|d| obj(vec![
                ("timestamp", Value::Number(d.timestamp as f64)),
                ("policy_id", Value::String(d.policy_id.clone())),
                ("selected_wan", Value::String(d.selected_wan.clone())),
                ("reason", Value::String(d.reason.clone())),
            ])).collect())),
            ("evaluated_at", Value::Number(now as f64)),
        ])
    }
}

pub fn default_sdwan_path() -> PathBuf {
    PathBuf::from("/var/lib/aegis/sdwan/state.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn two_wans() -> MultiWanState {
        let mut st = MultiWanState::default();
        st.upsert_link(WanLink {
            id: "wan1".into(), interface: "eth0".into(), mode: "dhcp".into(), gateway: "198.51.100.1".into(),
            ipv6_enabled: true, vlan_id: None, mtu: 1500, mss_clamp: Some(1452), weight: 3, priority: 1,
            monitors: vec!["1.1.1.1".into(), "9.9.9.9".into()], latency_ms: 25.0, jitter_ms: 12.0, packet_loss_pct: 0.0, up: true, enabled: true,
        }).unwrap();
        st.upsert_link(WanLink {
            id: "wan2".into(), interface: "eth1".into(), mode: "static".into(), gateway: "203.0.113.1".into(),
            ipv6_enabled: false, vlan_id: Some(200), mtu: 1492, mss_clamp: Some(1452), weight: 1, priority: 2,
            monitors: vec!["9.9.9.9".into()], latency_ms: 18.0, jitter_ms: 1.5, packet_loss_pct: 0.0, up: true, enabled: true,
        }).unwrap();
        st
    }

    #[test]
    fn voip_selects_lowest_jitter_and_failover_respects_hysteresis() {
        let mut st = two_wans();
        let voip = SdWanPolicy {
            id: "voip".into(), match_kind: "app".into(), match_value: "sip".into(),
            sla_profile: "low_jitter".into(), preferred_wan: "wan1".into(),
            max_latency_ms: 80.0, max_jitter_ms: 10.0, max_loss_pct: 1.0, schedule: "always".into(), enabled: true,
        };
        assert_eq!(st.select_wan_for_policy(&voip).unwrap().0, "wan2");
        assert_eq!(st.evaluate_failover(100), Some("wan2".into()));
        // wan2 goes down -> immediate failover to wan1 even inside cooldown!
        st.links.iter_mut().find(|l| l.id == "wan2").unwrap().up = false;
        assert_eq!(st.evaluate_failover(105), Some("wan1".into()));
    }
}
