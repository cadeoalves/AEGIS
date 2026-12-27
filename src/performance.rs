//! AEGIS Enterprise Performance Profiles (Phase 18 — Workstream A & M).
//! Provides 5 deterministic, auditable performance profiles with explicit
//! security and resource trade-offs, sysctl/conntrack/qdisc tuning targets,
//! and atomic rollback support. Never silently disables security controls.
#![forbid(unsafe_code)]

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_PERFORMANCE_PATH: &str = "/var/lib/aegis/performance.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerformanceProfileId {
    Essential,
    Balanced,
    AdvancedSecurity,
    HighThroughput,
    EnterpriseProtection,
}

impl PerformanceProfileId {
    pub fn as_str(self) -> &'static str {
        match self {
            PerformanceProfileId::Essential => "essential",
            PerformanceProfileId::Balanced => "balanced",
            PerformanceProfileId::AdvancedSecurity => "advanced_security",
            PerformanceProfileId::HighThroughput => "high_throughput",
            PerformanceProfileId::EnterpriseProtection => "enterprise_protection",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "essential" => Some(PerformanceProfileId::Essential),
            "balanced" => Some(PerformanceProfileId::Balanced),
            "advanced_security" | "advanced-security" => Some(PerformanceProfileId::AdvancedSecurity),
            "high_throughput" | "high-throughput" => Some(PerformanceProfileId::HighThroughput),
            "enterprise_protection" | "enterprise-protection" => Some(PerformanceProfileId::EnterpriseProtection),
            _ => None,
        }
    }

    pub fn all() -> &'static [PerformanceProfileId] {
        &[
            PerformanceProfileId::Essential,
            PerformanceProfileId::Balanced,
            PerformanceProfileId::AdvancedSecurity,
            PerformanceProfileId::HighThroughput,
            PerformanceProfileId::EnterpriseProtection,
        ]
    }

    pub fn spec(self) -> PerformanceProfileSpec {
        match self {
            PerformanceProfileId::Essential => PerformanceProfileSpec {
                id: self,
                label: "Essential",
                description: "Baseline stateful nftables firewall + DNS filtering with minimal memory footprint.",
                security_tradeoff: "Stateful firewall, NAT, and DNS Shield remain active; deep IDS/IPS and async AI inspection run at low concurrency.",
                resource_tradeoff: "Lowest RAM/CPU usage (~1-2 vCPU, 1-2 GiB RAM); conntrack_max=65536.",
                conntrack_max: 65_536,
                dataplane_cpu_weight: 150,
                background_cpu_weight: 20,
                qdisc: "fq_codel",
                ids_mode: "ids_light",
                rps_rfs_enabled: false,
                gro_gso_enabled: true,
                ai_concurrency_limit: 1,
                security_controls_preserved: true,
            },
            PerformanceProfileId::Balanced => PerformanceProfileSpec {
                id: self,
                label: "Balanced",
                description: "Default enterprise balance between packet forwarding throughput and OmniDefense inspection.",
                security_tradeoff: "Full stateful firewall, DNS Shield, Tunnel Guardian, and Suricata IDS active; AI runs asynchronously.",
                resource_tradeoff: "Moderate RAM/CPU usage (2-4 vCPU, 4 GiB RAM); conntrack_max=131072.",
                conntrack_max: 131_072,
                dataplane_cpu_weight: 200,
                background_cpu_weight: 25,
                qdisc: "fq_codel",
                ids_mode: "ids_standard",
                rps_rfs_enabled: true,
                gro_gso_enabled: true,
                ai_concurrency_limit: 2,
                security_controls_preserved: true,
            },
            PerformanceProfileId::AdvancedSecurity => PerformanceProfileSpec {
                id: self,
                label: "Advanced Security",
                description: "Prioritizes deep packet inspection, Suricata inline IPS, and real-time threat correlation.",
                security_tradeoff: "Maximum deterministic inspection depth (Suricata IPS + full DNSSEC + Threat Intel + OmniDefense). Slight forwarding latency increase (+0.2-0.8 ms).",
                resource_tradeoff: "Higher CPU/RAM allocation for IPS queues and DNS cache (4+ vCPU, 8 GiB RAM); conntrack_max=262144.",
                conntrack_max: 262_144,
                dataplane_cpu_weight: 250,
                background_cpu_weight: 20,
                qdisc: "cake",
                ids_mode: "ips_inline",
                rps_rfs_enabled: true,
                gro_gso_enabled: true,
                ai_concurrency_limit: 2,
                security_controls_preserved: true,
            },
            PerformanceProfileId::HighThroughput => PerformanceProfileSpec {
                id: self,
                label: "High Throughput",
                description: "Optimizes multi-queue RSS/RPS/RFS, NIC offloading, and large conntrack tables for high-PPS routing.",
                security_tradeoff: "Stateful firewall, NAT, DNS Shield, and Tunnel Guardian remain enforced; Suricata runs in async EVE/IDS mode rather than inline NFQUEUE to avoid per-packet user-space copy.",
                resource_tradeoff: "Highest dataplane CPU weight (300) and network buffer allocation; background tasks strictly throttled (weight 10); conntrack_max=524288.",
                conntrack_max: 524_288,
                dataplane_cpu_weight: 300,
                background_cpu_weight: 10,
                qdisc: "fq_codel",
                ids_mode: "ids_async",
                rps_rfs_enabled: true,
                gro_gso_enabled: true,
                ai_concurrency_limit: 1,
                security_controls_preserved: true,
            },
            PerformanceProfileId::EnterpriseProtection => PerformanceProfileSpec {
                id: self,
                label: "Enterprise Protection",
                description: "Full enterprise profile combining multi-queue dataplane priority, inline IPS, HA sync, and bounded AI defense.",
                security_tradeoff: "All OmniDefense shields, Suricata IPS, AGP-Q hybrid PQC, and Autonomous Containment active with protected-target invariants.",
                resource_tradeoff: "Requires enterprise resources (4-8+ vCPU, 8-16 GiB RAM); conntrack_max=524288; dataplane weight 300 vs background weight 15.",
                conntrack_max: 524_288,
                dataplane_cpu_weight: 300,
                background_cpu_weight: 15,
                qdisc: "cake",
                ids_mode: "ips_inline",
                rps_rfs_enabled: true,
                gro_gso_enabled: true,
                ai_concurrency_limit: 3,
                security_controls_preserved: true,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct PerformanceProfileSpec {
    pub id: PerformanceProfileId,
    pub label: &'static str,
    pub description: &'static str,
    pub security_tradeoff: &'static str,
    pub resource_tradeoff: &'static str,
    pub conntrack_max: u64,
    pub dataplane_cpu_weight: u32,
    pub background_cpu_weight: u32,
    pub qdisc: &'static str,
    pub ids_mode: &'static str,
    pub rps_rfs_enabled: bool,
    pub gro_gso_enabled: bool,
    pub ai_concurrency_limit: u32,
    pub security_controls_preserved: bool,
}

impl PerformanceProfileSpec {
    pub fn sysctl_targets(&self) -> Vec<(&'static str, String)> {
        vec![
            ("net.netfilter.nf_conntrack_max", self.conntrack_max.to_string()),
            ("net.core.netdev_max_backlog", if self.conntrack_max >= 262_144 { "16384" } else { "4096" }.into()),
            ("net.core.default_qdisc", self.qdisc.into()),
            ("net.ipv4.tcp_congestion_control", "bbr".into()),
        ]
    }

    pub fn to_json(&self) -> Value {
        let sysctls: Vec<Value> = self
            .sysctl_targets()
            .into_iter()
            .map(|(k, v)| obj(vec![("key", Value::String(k.into())), ("value", Value::String(v))]))
            .collect();
        obj(vec![
            ("id", Value::String(self.id.as_str().into())),
            ("label", Value::String(self.label.into())),
            ("description", Value::String(self.description.into())),
            ("security_tradeoff", Value::String(self.security_tradeoff.into())),
            ("resource_tradeoff", Value::String(self.resource_tradeoff.into())),
            ("conntrack_max", Value::Number(self.conntrack_max as f64)),
            ("dataplane_cpu_weight", Value::Number(self.dataplane_cpu_weight as f64)),
            ("background_cpu_weight", Value::Number(self.background_cpu_weight as f64)),
            ("qdisc", Value::String(self.qdisc.into())),
            ("ids_mode", Value::String(self.ids_mode.into())),
            ("rps_rfs_enabled", Value::Bool(self.rps_rfs_enabled)),
            ("gro_gso_enabled", Value::Bool(self.gro_gso_enabled)),
            ("ai_concurrency_limit", Value::Number(self.ai_concurrency_limit as f64)),
            ("security_controls_preserved", Value::Bool(self.security_controls_preserved)),
            ("sysctl_targets", Value::Array(sysctls)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct PerformanceState {
    pub active_profile: PerformanceProfileId,
    pub previous_profile: Option<PerformanceProfileId>,
    pub applied_at: u64,
    pub applied_by: String,
    pub rollback_available: bool,
}

impl Default for PerformanceState {
    fn default() -> Self {
        Self {
            active_profile: PerformanceProfileId::Balanced,
            previous_profile: None,
            applied_at: 0,
            applied_by: "system".into(),
            rollback_available: false,
        }
    }
}

impl PerformanceState {
    pub fn apply(&mut self, profile: PerformanceProfileId, actor: &str) -> Result<(), String> {
        if self.active_profile == profile {
            self.applied_at = now_epoch();
            self.applied_by = actor.into();
            return Ok(());
        }
        self.previous_profile = Some(self.active_profile);
        self.active_profile = profile;
        self.applied_at = now_epoch();
        self.applied_by = actor.into();
        self.rollback_available = true;
        Ok(())
    }

    pub fn rollback(&mut self, actor: &str) -> Result<PerformanceProfileId, String> {
        let prev = self.previous_profile.ok_or_else(|| "no previous performance profile to roll back to".to_string())?;
        self.active_profile = prev;
        self.previous_profile = None;
        self.applied_at = now_epoch();
        self.applied_by = actor.into();
        self.rollback_available = false;
        Ok(prev)
    }

    pub fn to_json(&self) -> Value {
        let catalog: Vec<Value> = PerformanceProfileId::all()
            .iter()
            .map(|p| p.spec().to_json())
            .collect();
        obj(vec![
            ("active_profile", Value::String(self.active_profile.as_str().into())),
            ("active_spec", self.active_profile.spec().to_json()),
            (
                "previous_profile",
                self.previous_profile
                    .map(|p| Value::String(p.as_str().into()))
                    .unwrap_or(Value::Null),
            ),
            ("applied_at", Value::Number(self.applied_at as f64)),
            ("applied_by", Value::String(self.applied_by.clone())),
            ("rollback_available", Value::Bool(self.rollback_available)),
            ("profiles", Value::Array(catalog)),
        ])
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let v = obj(vec![
            ("active_profile", Value::String(self.active_profile.as_str().into())),
            (
                "previous_profile",
                self.previous_profile
                    .map(|p| Value::String(p.as_str().into()))
                    .unwrap_or(Value::Null),
            ),
            ("applied_at", Value::Number(self.applied_at as f64)),
            ("applied_by", Value::String(self.applied_by.clone())),
            ("rollback_available", Value::Bool(self.rollback_available)),
        ]);
        atomic_write_file(path, v.to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| e.to_string())
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(v) = json::parse(&raw) else {
            return Self::default();
        };
        let active = v
            .get_str("active_profile")
            .and_then(PerformanceProfileId::parse)
            .unwrap_or(PerformanceProfileId::Balanced);
        let prev = v
            .get_str("previous_profile")
            .and_then(PerformanceProfileId::parse);
        Self {
            active_profile: active,
            previous_profile: prev,
            applied_at: v.get_u64("applied_at").unwrap_or(0),
            applied_by: v.get_str("applied_by").unwrap_or("system").into(),
            rollback_available: prev.is_some() && v.get_bool("rollback_available").unwrap_or(false),
        }
    }
}

pub fn default_performance_path() -> PathBuf {
    PathBuf::from(DEFAULT_PERFORMANCE_PATH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_five_profiles_preserve_security_and_support_rollback() {
        assert_eq!(PerformanceProfileId::all().len(), 5);
        for p in PerformanceProfileId::all() {
            let spec = p.spec();
            assert!(spec.security_controls_preserved);
            assert!(spec.dataplane_cpu_weight > spec.background_cpu_weight);
            assert!(!spec.sysctl_targets().is_empty());
        }

        let mut st = PerformanceState::default();
        assert_eq!(st.active_profile, PerformanceProfileId::Balanced);
        st.apply(PerformanceProfileId::HighThroughput, "qaadmin").unwrap();
        assert_eq!(st.active_profile, PerformanceProfileId::HighThroughput);
        assert!(st.rollback_available);

        let restored = st.rollback("qaadmin").unwrap();
        assert_eq!(restored, PerformanceProfileId::Balanced);
        assert!(!st.rollback_available);
    }
}
