//! AEGIS Adaptive Threat Defense & Distributed Attack Mitigation (Phase 20).
//! Multi-signal traffic correlation, kernel/XDP capability discovery,
//! stateful conntrack protection, bounded nftables mitigation, upstream
//! integration, and HA policy synchronization.
#![forbid(unsafe_code)]

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_ADAPTIVE_DIR: &str = "/var/lib/aegis/adaptive_defense";
pub const DEFAULT_ADAPTIVE_PATH: &str = "/var/lib/aegis/adaptive_defense/state.json";
pub const MAX_BOUNDED_PATTERNS: usize = 128;
pub const MAX_BOUNDED_RULES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdaptiveMode {
    MonitorOnly,
    Advisory,
    Assisted,
    Autonomous,
}

impl AdaptiveMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MonitorOnly => "monitor_only",
            Self::Advisory => "advisory",
            Self::Assisted => "assisted",
            Self::Autonomous => "autonomous",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "advisory" => Self::Advisory,
            "assisted" => Self::Assisted,
            "autonomous" => Self::Autonomous,
            _ => Self::MonitorOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatClass {
    LegitimateGrowth,
    BusinessPeak,
    FlashCrowd,
    PortScan,
    AuthAbuse,
    ProtocolAnomaly,
    SynFlood,
    UdpFlood,
    IcmpFlood,
    DnsAmplification,
    ConntrackExhaustion,
    EgressAbuse,
}

impl ThreatClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LegitimateGrowth => "legitimate_growth",
            Self::BusinessPeak => "business_peak",
            Self::FlashCrowd => "flash_crowd",
            Self::PortScan => "port_scan",
            Self::AuthAbuse => "auth_abuse",
            Self::ProtocolAnomaly => "protocol_anomaly",
            Self::SynFlood => "syn_flood",
            Self::UdpFlood => "udp_flood",
            Self::IcmpFlood => "icmp_flood",
            Self::DnsAmplification => "dns_amplification",
            Self::ConntrackExhaustion => "conntrack_exhaustion",
            Self::EgressAbuse => "egress_abuse",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitigationAction {
    Monitor,
    Alert,
    IncreaseObservation,
    RateLimit,
    ServiceConnLimit,
    FlowPatternFilter,
    TempContainment,
    ProtocolMitigation,
    DeviceQuarantine,
    UpstreamNotify,
}

impl MitigationAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Alert => "alert",
            Self::IncreaseObservation => "increase_observation",
            Self::RateLimit => "rate_limit",
            Self::ServiceConnLimit => "service_conn_limit",
            Self::FlowPatternFilter => "flow_pattern_filter",
            Self::TempContainment => "temp_containment",
            Self::ProtocolMitigation => "protocol_mitigation",
            Self::DeviceQuarantine => "device_quarantine",
            Self::UpstreamNotify => "upstream_notify",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "alert" => Self::Alert,
            "increase_observation" => Self::IncreaseObservation,
            "rate_limit" => Self::RateLimit,
            "service_conn_limit" => Self::ServiceConnLimit,
            "flow_pattern_filter" => Self::FlowPatternFilter,
            "temp_containment" => Self::TempContainment,
            "protocol_mitigation" => Self::ProtocolMitigation,
            "device_quarantine" => Self::DeviceQuarantine,
            "upstream_notify" => Self::UpstreamNotify,
            _ => Self::Monitor,
        }
    }
    pub fn is_enforcing(self) -> bool {
        matches!(
            self,
            Self::RateLimit
                | Self::ServiceConnLimit
                | Self::FlowPatternFilter
                | Self::TempContainment
                | Self::ProtocolMitigation
        )
    }
}

#[derive(Debug, Clone)]
pub struct TrafficSignalSnapshot {
    pub ip_version: u8,
    pub protocol: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub syn_ratio: f64,
    pub avg_pkt_len: u32,
    pub pps: u64,
    pub bps: u64,
    pub conn_rate_per_sec: u64,
    pub concurrent_conns: u64,
    pub invalid_state_ratio: f64,
    pub direction: String,
    pub interface: String,
    pub vlan_id: Option<u16>,
    pub source_diversity: u32,
    pub dst_concentration: f64,
    pub frag_ratio: f64,
    pub retrans_ratio: f64,
    pub ids_severity: u8,
    pub service_name: String,
    pub auth_failures_per_min: u32,
}

fn j_f64(v: &Value, k: &str) -> Option<f64> {
    v.get(k).and_then(|x| x.as_f64())
}

impl TrafficSignalSnapshot {
    pub fn from_json(v: &Value) -> Self {
        Self {
            ip_version: v.get_u64("ip_version").unwrap_or(4) as u8,
            protocol: v.get_str("protocol").unwrap_or("tcp").to_ascii_lowercase(),
            src_ip: v.get_str("src_ip").unwrap_or("").to_string(),
            dst_ip: v.get_str("dst_ip").unwrap_or("").to_string(),
            src_port: v.get_u64("src_port").unwrap_or(0) as u16,
            dst_port: v.get_u64("dst_port").unwrap_or(0) as u16,
            syn_ratio: j_f64(v, "syn_ratio").unwrap_or(0.0),
            avg_pkt_len: v.get_u64("avg_pkt_len").unwrap_or(512) as u32,
            pps: v.get_u64("pps").unwrap_or(0),
            bps: v.get_u64("bps").unwrap_or(0),
            conn_rate_per_sec: v.get_u64("conn_rate_per_sec").unwrap_or(0),
            concurrent_conns: v.get_u64("concurrent_conns").unwrap_or(0),
            invalid_state_ratio: j_f64(v, "invalid_state_ratio").unwrap_or(0.0),
            direction: v.get_str("direction").unwrap_or("ingress").to_ascii_lowercase(),
            interface: v.get_str("interface").unwrap_or("ens18").to_string(),
            vlan_id: v.get_u64("vlan_id").map(|x| x as u16),
            source_diversity: v.get_u64("source_diversity").unwrap_or(1) as u32,
            dst_concentration: j_f64(v, "dst_concentration").unwrap_or(0.0),
            frag_ratio: j_f64(v, "frag_ratio").unwrap_or(0.0),
            retrans_ratio: j_f64(v, "retrans_ratio").unwrap_or(0.0),
            ids_severity: v.get_u64("ids_severity").unwrap_or(0) as u8,
            service_name: v.get_str("service_name").unwrap_or("general").to_string(),
            auth_failures_per_min: v.get_u64("auth_failures_per_min").unwrap_or(0) as u32,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AttackPattern {
    pub id: String,
    pub threat_class: String,
    pub service: String,
    pub protocol: String,
    pub direction: String,
    pub interface: String,
    pub source_diversity: u32,
    pub pps: u64,
    pub bps: u64,
    pub confidence: u8,
    pub risk: u8,
    pub evidence: Vec<String>,
    pub first_seen: u64,
    pub last_seen: u64,
}

impl AttackPattern {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("threat_class", Value::String(self.threat_class.clone())),
            ("service", Value::String(self.service.clone())),
            ("protocol", Value::String(self.protocol.clone())),
            ("direction", Value::String(self.direction.clone())),
            ("interface", Value::String(self.interface.clone())),
            ("source_diversity", Value::Number(self.source_diversity as f64)),
            ("pps", Value::Number(self.pps as f64)),
            ("bps", Value::Number(self.bps as f64)),
            ("confidence", Value::Number(self.confidence as f64)),
            ("risk", Value::Number(self.risk as f64)),
            ("evidence", Value::Array(self.evidence.iter().cloned().map(Value::String).collect())),
            ("first_seen", Value::Number(self.first_seen as f64)),
            ("last_seen", Value::Number(self.last_seen as f64)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct MitigationRule {
    pub id: String,
    pub evidence: String,
    pub service: String,
    pub interface: String,
    pub protocol: String,
    pub dst_port: u16,
    pub src_ip: String,
    pub match_criteria: String,
    pub risk: u8,
    pub confidence: u8,
    pub action: MitigationAction,
    pub rate_limit_pps: u32,
    pub created_at: u64,
    pub expires_at: u64,
    pub packets_blocked: u64,
    pub bytes_blocked: u64,
    pub rollback_token: String,
    pub audit_ref: String,
    pub enforcement_state: String,
    pub active: bool,
}

impl MitigationRule {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("evidence", Value::String(self.evidence.clone())),
            ("service", Value::String(self.service.clone())),
            ("interface", Value::String(self.interface.clone())),
            ("protocol", Value::String(self.protocol.clone())),
            ("dst_port", Value::Number(self.dst_port as f64)),
            ("src_ip", Value::String(self.src_ip.clone())),
            ("match_criteria", Value::String(self.match_criteria.clone())),
            ("risk", Value::Number(self.risk as f64)),
            ("confidence", Value::Number(self.confidence as f64)),
            ("action", Value::String(self.action.as_str().into())),
            ("rate_limit_pps", Value::Number(self.rate_limit_pps as f64)),
            ("created_at", Value::Number(self.created_at as f64)),
            ("expires_at", Value::Number(self.expires_at as f64)),
            ("packets_blocked", Value::Number(self.packets_blocked as f64)),
            ("bytes_blocked", Value::Number(self.bytes_blocked as f64)),
            ("rollback_token", Value::String(self.rollback_token.clone())),
            ("audit_ref", Value::String(self.audit_ref.clone())),
            ("enforcement_state", Value::String(self.enforcement_state.clone())),
            ("active", Value::Bool(self.active)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct AdaptiveConfig {
    pub mode: AdaptiveMode,
    pub baseline_pps: u64,
    pub burst_multiplier: f64,
    pub min_confidence: u8,
    pub default_ttl_secs: u64,
    pub cooldown_secs: u64,
    pub max_active_rules: usize,
    pub max_rules_per_minute: usize,
    pub conntrack_warn_pct: u8,
    pub conntrack_crit_pct: u8,
    pub xdp_acceleration_enabled: bool,
    pub protected_networks: Vec<String>,
    pub protected_services: Vec<String>,
    pub emergency_stop: bool,
}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        Self {
            mode: AdaptiveMode::Assisted,
            baseline_pps: 2_000,
            burst_multiplier: 3.0,
            min_confidence: 65,
            default_ttl_secs: 600,
            cooldown_secs: 120,
            max_active_rules: 32,
            max_rules_per_minute: 10,
            conntrack_warn_pct: 75,
            conntrack_crit_pct: 90,
            xdp_acceleration_enabled: false, // conservative compatibility fallback
            protected_networks: vec![
                "127.0.0.0/8".into(),
                "::1/128".into(),
                "10.120.1.0/24".into(),
            ],
            protected_services: vec![
                "ssh-admin".into(),
                "aegis-web".into(),
                "aegis-cluster".into(),
                "aegis-update".into(),
                "dhcp".into(),
            ],
            emergency_stop: false,
        }
    }
}

impl AdaptiveConfig {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("mode", Value::String(self.mode.as_str().into())),
            ("baseline_pps", Value::Number(self.baseline_pps as f64)),
            ("burst_multiplier", Value::Number(self.burst_multiplier)),
            ("min_confidence", Value::Number(self.min_confidence as f64)),
            ("default_ttl_secs", Value::Number(self.default_ttl_secs as f64)),
            ("cooldown_secs", Value::Number(self.cooldown_secs as f64)),
            ("max_active_rules", Value::Number(self.max_active_rules as f64)),
            ("max_rules_per_minute", Value::Number(self.max_rules_per_minute as f64)),
            ("conntrack_warn_pct", Value::Number(self.conntrack_warn_pct as f64)),
            ("conntrack_crit_pct", Value::Number(self.conntrack_crit_pct as f64)),
            ("xdp_acceleration_enabled", Value::Bool(self.xdp_acceleration_enabled)),
            ("protected_networks", Value::Array(self.protected_networks.iter().cloned().map(Value::String).collect())),
            ("protected_services", Value::Array(self.protected_services.iter().cloned().map(Value::String).collect())),
            ("emergency_stop", Value::Bool(self.emergency_stop)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct AdaptiveDefenseState {
    pub generation: u64,
    pub config: AdaptiveConfig,
    pub patterns: Vec<AttackPattern>,
    pub rules: Vec<MitigationRule>,
    pub enforcement_state: String,
    pub nft_last_error: String,
    pub nft_synced_at: Option<u64>,
    pub upstream_provider: String,
    pub upstream_enabled: bool,
    pub upstream_scope: String,
    pub upstream_status: String,
    pub last_evaluation_at: Option<u64>,
}

impl Default for AdaptiveDefenseState {
    fn default() -> Self {
        Self {
            generation: 1,
            config: AdaptiveConfig::default(),
            patterns: Vec::new(),
            rules: Vec::new(),
            enforcement_state: "released".into(),
            nft_last_error: String::new(),
            nft_synced_at: None,
            upstream_provider: "cloudflare".into(),
            upstream_enabled: false,
            upstream_scope: "app_l7_waf".into(),
            upstream_status: "disabled".into(),
            last_evaluation_at: None,
        }
    }
}

impl AdaptiveDefenseState {
    pub fn is_protected_target(&self, src_ip: &str, service: &str) -> bool {
        if self.config.protected_services.iter().any(|s| s.eq_ignore_ascii_case(service)) {
            return true;
        }
        if src_ip == "127.0.0.1" || src_ip == "::1" || src_ip.starts_with("10.120.1.") {
            return true;
        }
        false
    }

    pub fn expire_rules(&mut self, now: u64) -> usize {
        let mut expired = 0usize;
        for r in &mut self.rules {
            if r.active && now >= r.expires_at {
                r.active = false;
                r.enforcement_state = "expired".into();
                expired += 1;
            }
        }
        if expired > 0 {
            self.generation += 1;
        }
        expired
    }

    /// Multi-signal deterministic correlation: requires >= 2 independent signals
    /// before classifying an attack, protecting against single-metric false positives.
    pub fn evaluate_signal(&mut self, sig: &TrafficSignalSnapshot, now: u64) -> Value {
        self.expire_rules(now);
        self.last_evaluation_at = Some(now);
        let burst_limit = (self.config.baseline_pps as f64 * self.config.burst_multiplier) as u64;
        let mut evidence: Vec<String> = Vec::new();
        let mut threat = ThreatClass::LegitimateGrowth;
        let mut confidence: u8 = 15;
        let mut risk: u8 = 10;
        let mut recommended = MitigationAction::Monitor;

        if sig.pps > burst_limit {
            evidence.push(format!("pps={} > burst_limit={}", sig.pps, burst_limit));
        }
        if sig.protocol == "tcp" && sig.syn_ratio >= 0.85 && sig.conn_rate_per_sec > 200 {
            evidence.push(format!("syn_ratio={:.2}", sig.syn_ratio));
            evidence.push(format!("conn_rate={}/s", sig.conn_rate_per_sec));
            threat = ThreatClass::SynFlood;
            confidence = 88;
            risk = 85;
            recommended = MitigationAction::RateLimit;
        } else if sig.protocol == "udp" && sig.dst_port == 53 && sig.pps > burst_limit && sig.avg_pkt_len >= 512 {
            evidence.push("udp_port=53".into());
            evidence.push(format!("avg_pkt_len={}", sig.avg_pkt_len));
            threat = ThreatClass::DnsAmplification;
            confidence = 86;
            risk = 82;
            recommended = MitigationAction::ProtocolMitigation;
        } else if sig.protocol == "udp" && sig.pps > burst_limit && sig.frag_ratio >= 0.25 {
            evidence.push(format!("frag_ratio={:.2}", sig.frag_ratio));
            threat = ThreatClass::UdpFlood;
            confidence = 84;
            risk = 80;
            recommended = MitigationAction::RateLimit;
        } else if sig.protocol == "icmp" && sig.pps > burst_limit / 2 && sig.source_diversity >= 1 {
            evidence.push("icmp_high_pps".into());
            threat = ThreatClass::IcmpFlood;
            confidence = 80;
            risk = 70;
            recommended = MitigationAction::RateLimit;
        } else if sig.auth_failures_per_min >= 20 && sig.conn_rate_per_sec >= 5 {
            evidence.push(format!("auth_failures={}/min", sig.auth_failures_per_min));
            threat = ThreatClass::AuthAbuse;
            confidence = 82;
            risk = 75;
            recommended = MitigationAction::TempContainment;
        } else if sig.invalid_state_ratio >= 0.5 && sig.retrans_ratio >= 0.3 {
            evidence.push(format!("invalid_state={:.2}", sig.invalid_state_ratio));
            evidence.push(format!("retrans={:.2}", sig.retrans_ratio));
            threat = ThreatClass::ProtocolAnomaly;
            confidence = 78;
            risk = 68;
            recommended = MitigationAction::FlowPatternFilter;
        } else if sig.direction == "egress" && sig.pps > burst_limit && sig.dst_concentration < 0.2 {
            evidence.push("egress_high_pps_fanout".into());
            threat = ThreatClass::EgressAbuse;
            confidence = 83;
            risk = 79;
            recommended = MitigationAction::RateLimit;
        } else if sig.pps > burst_limit && sig.source_diversity >= 50 && sig.invalid_state_ratio < 0.1 {
            // Legitimate flash crowd / business peak: high source diversity, low invalid state
            evidence.push(format!("source_diversity={}", sig.source_diversity));
            evidence.push("low_invalid_state".into());
            threat = ThreatClass::FlashCrowd;
            confidence = 70;
            risk = 25;
            recommended = MitigationAction::IncreaseObservation;
        }

        if sig.ids_severity >= 2 {
            evidence.push(format!("ids_severity={}", sig.ids_severity));
            confidence = confidence.saturating_add(10).min(99);
            risk = risk.saturating_add(10).min(99);
        }

        let protected = self.is_protected_target(&sig.src_ip, &sig.service_name);
        if protected && recommended.is_enforcing() {
            recommended = MitigationAction::Alert;
            evidence.push("protected_resource_exclusion".into());
        }

        if evidence.len() >= 2 && threat != ThreatClass::LegitimateGrowth {
            let pat = AttackPattern {
                id: format!("pat-{now}-{}", self.patterns.len() + 1),
                threat_class: threat.as_str().into(),
                service: sig.service_name.clone(),
                protocol: sig.protocol.clone(),
                direction: sig.direction.clone(),
                interface: sig.interface.clone(),
                source_diversity: sig.source_diversity,
                pps: sig.pps,
                bps: sig.bps,
                confidence,
                risk,
                evidence: evidence.clone(),
                first_seen: now,
                last_seen: now,
            };
            self.patterns.insert(0, pat);
            if self.patterns.len() > MAX_BOUNDED_PATTERNS {
                self.patterns.truncate(MAX_BOUNDED_PATTERNS);
            }
        }

        let mut auto_mitigated = false;
        if self.config.mode == AdaptiveMode::Autonomous
            && !self.config.emergency_stop
            && !protected
            && evidence.len() >= 2
            && confidence >= self.config.min_confidence
            && recommended.is_enforcing()
        {
            if let Ok(_) = self.add_mitigation(
                &evidence.join("; "),
                &sig.service_name,
                &sig.interface,
                &sig.protocol,
                sig.dst_port,
                &sig.src_ip,
                recommended,
                (self.config.baseline_pps.max(100) as u32).min(5000),
                self.config.default_ttl_secs,
                risk,
                confidence,
                "autonomous",
                now,
            ) {
                auto_mitigated = true;
            }
        }

        obj(vec![
            ("threat_class", Value::String(threat.as_str().into())),
            ("confidence", Value::Number(confidence as f64)),
            ("risk", Value::Number(risk as f64)),
            ("recommended_action", Value::String(recommended.as_str().into())),
            ("protected_excluded", Value::Bool(protected)),
            ("auto_mitigated", Value::Bool(auto_mitigated)),
            ("evidence", Value::Array(evidence.into_iter().map(Value::String).collect())),
        ])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_mitigation(
        &mut self,
        evidence: &str,
        service: &str,
        interface: &str,
        protocol: &str,
        dst_port: u16,
        src_ip: &str,
        action: MitigationAction,
        rate_limit_pps: u32,
        ttl_secs: u64,
        risk: u8,
        confidence: u8,
        audit_ref: &str,
        now: u64,
    ) -> Result<MitigationRule, String> {
        if self.config.emergency_stop {
            return Err("emergency_stop active".into());
        }
        if self.is_protected_target(src_ip, service) && action.is_enforcing() {
            return Err("protected_resource_excluded".into());
        }
        self.expire_rules(now);
        let active_count = self.rules.iter().filter(|r| r.active).count();
        if active_count >= self.config.max_active_rules.min(MAX_BOUNDED_RULES) {
            return Err("max_active_rules circuit breaker reached".into());
        }
        let recent_count = self.rules.iter().filter(|r| now.saturating_sub(r.created_at) < 60).count();
        if recent_count >= self.config.max_rules_per_minute {
            return Err("max_rules_per_minute circuit breaker reached".into());
        }
        if !src_ip.is_empty() && src_ip.parse::<IpAddr>().is_err() {
            return Err("invalid src_ip".into());
        }
        let proto = match protocol {
            "tcp" | "udp" | "icmp" => protocol.to_string(),
            _ => "tcp".to_string(),
        };
        let id = format!("adm-{now}-{}", self.generation + 1);
        let rule = MitigationRule {
            id: id.clone(),
            evidence: evidence.to_string(),
            service: service.to_string(),
            interface: interface.to_string(),
            protocol: proto.clone(),
            dst_port,
            src_ip: src_ip.to_string(),
            match_criteria: format!("proto={proto} dst_port={dst_port} src={}", if src_ip.is_empty() { "any" } else { src_ip }),
            risk,
            confidence,
            action,
            rate_limit_pps: rate_limit_pps.max(10),
            created_at: now,
            expires_at: now.saturating_add(ttl_secs.clamp(30, 86400)),
            packets_blocked: 0,
            bytes_blocked: 0,
            rollback_token: format!("rb-{id}"),
            audit_ref: audit_ref.to_string(),
            enforcement_state: "pending".into(),
            active: true,
        };
        self.rules.insert(0, rule.clone());
        if self.rules.len() > MAX_BOUNDED_RULES {
            self.rules.truncate(MAX_BOUNDED_RULES);
        }
        self.generation += 1;
        Ok(rule)
    }

    pub fn rollback_rule(&mut self, id: &str) -> Result<(), String> {
        let r = self.rules.iter_mut().find(|x| x.id == id).ok_or_else(|| "rule not found".to_string())?;
        r.active = false;
        r.enforcement_state = "rolled_back".into();
        self.generation += 1;
        Ok(())
    }

    pub fn emergency_stop(&mut self) {
        self.config.emergency_stop = true;
        for r in &mut self.rules {
            if r.active {
                r.active = false;
                r.enforcement_state = "rolled_back".into();
            }
        }
        self.generation += 1;
    }

    pub fn render_nft_ruleset(&self) -> Result<String, String> {
        let mut lines = vec![
            "table inet aegis_adaptive_defense".to_string(),
            "delete table inet aegis_adaptive_defense".to_string(),
            "table inet aegis_adaptive_defense {".to_string(),
            "  chain input_mitigation {".to_string(),
            "    type filter hook input priority filter - 10; policy accept;".to_string(),
        ];
        for r in &self.rules {
            if !r.active || !r.action.is_enforcing() {
                continue;
            }
            let src_clause = if !r.src_ip.is_empty() {
                match r.src_ip.parse::<IpAddr>() {
                    Ok(IpAddr::V4(ip)) => format!("ip saddr {ip} "),
                    Ok(IpAddr::V6(ip)) => format!("ip6 saddr {ip} "),
                    Err(_) => return Err(format!("invalid ip in rule {}", r.id)),
                }
            } else {
                String::new()
            };
            let port_clause = if r.dst_port > 0 && (r.protocol == "tcp" || r.protocol == "udp") {
                format!("{} dport {} ", r.protocol, r.dst_port)
            } else if r.protocol == "icmp" {
                "ip protocol icmp ".to_string()
            } else {
                String::new()
            };
            let act_clause = match r.action {
                MitigationAction::RateLimit | MitigationAction::ProtocolMitigation => {
                    format!("limit rate over {}/second counter drop", r.rate_limit_pps)
                }
                _ => "counter drop".to_string(),
            };
            lines.push(format!("    {src_clause}{port_clause}{act_clause} comment \"{}\"", r.id));
        }
        lines.push("  }".to_string());
        lines.push("}".to_string());
        Ok(lines.join("\n") + "\n")
    }

    pub fn sync_nft(&mut self) -> Result<String, String> {
        self.expire_rules(now_epoch());
        let ruleset = self.render_nft_ruleset()?;
        match crate::firewall::FirewallEngine::run_nft(&ruleset, false) {
            Ok(()) => {
                let any_active = self.rules.iter().any(|r| r.active && r.action.is_enforcing());
                self.enforcement_state = if any_active { "applied" } else { "released" }.into();
                self.nft_last_error.clear();
                self.nft_synced_at = Some(now_epoch());
                for r in &mut self.rules {
                    if r.active && r.action.is_enforcing() {
                        r.enforcement_state = "applied".into();
                    }
                }
                Ok(ruleset)
            }
            Err(e) => {
                let msg = e.to_string();
                self.enforcement_state = "failed".into();
                self.nft_last_error = msg.clone();
                Err(msg)
            }
        }
    }

    pub fn export_ha_sync(&self) -> Value {
        obj(vec![
            ("generation", Value::Number(self.generation as f64)),
            ("mode", Value::String(self.config.mode.as_str().into())),
            ("emergency_stop", Value::Bool(self.config.emergency_stop)),
            ("protected_networks", Value::Array(self.config.protected_networks.iter().cloned().map(Value::String).collect())),
            ("protected_services", Value::Array(self.config.protected_services.iter().cloned().map(Value::String).collect())),
            ("rules", Value::Array(self.rules.iter().filter(|r| r.active).map(|r| r.to_json()).collect())),
        ])
    }

    pub fn apply_ha_sync(&mut self, v: &Value) -> Result<usize, String> {
        let gen = v.get_u64("generation").unwrap_or(0);
        if gen <= self.generation {
            return Ok(0);
        }
        if let Some(m) = v.get_str("mode") {
            self.config.mode = AdaptiveMode::parse(m);
        }
        if let Some(es) = v.get_bool("emergency_stop") {
            self.config.emergency_stop = es;
        }
        let mut count = 0usize;
        if let Some(arr) = v.get("rules").and_then(|x| x.as_array()) {
            self.rules.clear();
            for item in arr.iter().take(MAX_BOUNDED_RULES) {
                self.rules.push(MitigationRule {
                    id: item.get_str("id").unwrap_or("").into(),
                    evidence: item.get_str("evidence").unwrap_or("").into(),
                    service: item.get_str("service").unwrap_or("").into(),
                    // Preserve local interface mapping rather than blindly overwriting device-specific names
                    interface: "ha-synced".into(),
                    protocol: item.get_str("protocol").unwrap_or("tcp").into(),
                    dst_port: item.get_u64("dst_port").unwrap_or(0) as u16,
                    src_ip: item.get_str("src_ip").unwrap_or("").into(),
                    match_criteria: item.get_str("match_criteria").unwrap_or("").into(),
                    risk: item.get_u64("risk").unwrap_or(50) as u8,
                    confidence: item.get_u64("confidence").unwrap_or(50) as u8,
                    action: MitigationAction::parse(item.get_str("action").unwrap_or("rate_limit")),
                    rate_limit_pps: item.get_u64("rate_limit_pps").unwrap_or(500) as u32,
                    created_at: item.get_u64("created_at").unwrap_or(0),
                    expires_at: item.get_u64("expires_at").unwrap_or(0),
                    packets_blocked: item.get_u64("packets_blocked").unwrap_or(0),
                    bytes_blocked: item.get_u64("bytes_blocked").unwrap_or(0),
                    rollback_token: item.get_str("rollback_token").unwrap_or("").into(),
                    audit_ref: item.get_str("audit_ref").unwrap_or("ha-sync").into(),
                    enforcement_state: "pending".into(),
                    active: item.get_bool("active").unwrap_or(true),
                });
                count += 1;
            }
        }
        self.generation = gen;
        Ok(count)
    }

    pub fn to_json(&self) -> Value {
        let active_rules = self.rules.iter().filter(|r| r.active).count();
        obj(vec![
            ("generation", Value::Number(self.generation as f64)),
            ("enforcement_state", Value::String(self.enforcement_state.clone())),
            ("nft_table", Value::String("inet aegis_adaptive_defense".into())),
            ("nft_last_error", Value::String(self.nft_last_error.clone())),
            ("nft_synced_at", self.nft_synced_at.map(|t| Value::Number(t as f64)).unwrap_or(Value::Null)),
            ("active_mitigations", Value::Number(active_rules as f64)),
            ("patterns_count", Value::Number(self.patterns.len() as f64)),
            ("config", self.config.to_json()),
            ("patterns", Value::Array(self.patterns.iter().map(|p| p.to_json()).collect())),
            ("rules", Value::Array(self.rules.iter().map(|r| r.to_json()).collect())),
            ("upstream", obj(vec![
                ("enabled", Value::Bool(self.upstream_enabled)),
                ("provider", Value::String(self.upstream_provider.clone())),
                ("scope", Value::String(self.upstream_scope.clone())),
                ("status", Value::String(self.upstream_status.clone())),
            ])),
            ("conntrack", probe_conntrack_pressure(self.config.conntrack_warn_pct, self.config.conntrack_crit_pct)),
            ("capabilities", probe_kernel_capabilities()),
        ])
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        atomic_write_file(path, self.to_json().to_json_string().as_bytes(), Some(0o640)).map_err(|e| e.to_string())
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else { return Self::default() };
        let Ok(v) = json::parse(&raw) else { return Self::default() };
        let mut st = Self::default();
        st.generation = v.get_u64("generation").unwrap_or(1);
        if let Some(s) = v.get_str("enforcement_state") { st.enforcement_state = s.into(); }
        if let Some(s) = v.get_str("nft_last_error") { st.nft_last_error = s.into(); }
        st.nft_synced_at = v.get_u64("nft_synced_at");
        if let Some(c) = v.get("config") {
            if let Some(m) = c.get_str("mode") { st.config.mode = AdaptiveMode::parse(m); }
            if let Some(x) = c.get_u64("baseline_pps") { st.config.baseline_pps = x; }
            if let Some(x) = j_f64(c, "burst_multiplier") { st.config.burst_multiplier = x; }
            if let Some(x) = c.get_u64("min_confidence") { st.config.min_confidence = x as u8; }
            if let Some(x) = c.get_u64("default_ttl_secs") { st.config.default_ttl_secs = x; }
            if let Some(x) = c.get_bool("xdp_acceleration_enabled") { st.config.xdp_acceleration_enabled = x; }
            if let Some(x) = c.get_bool("emergency_stop") { st.config.emergency_stop = x; }
        }
        if let Some(arr) = v.get("rules").and_then(|x| x.as_array()) {
            for item in arr.iter().take(MAX_BOUNDED_RULES) {
                st.rules.push(MitigationRule {
                    id: item.get_str("id").unwrap_or("").into(),
                    evidence: item.get_str("evidence").unwrap_or("").into(),
                    service: item.get_str("service").unwrap_or("").into(),
                    interface: item.get_str("interface").unwrap_or("").into(),
                    protocol: item.get_str("protocol").unwrap_or("tcp").into(),
                    dst_port: item.get_u64("dst_port").unwrap_or(0) as u16,
                    src_ip: item.get_str("src_ip").unwrap_or("").into(),
                    match_criteria: item.get_str("match_criteria").unwrap_or("").into(),
                    risk: item.get_u64("risk").unwrap_or(0) as u8,
                    confidence: item.get_u64("confidence").unwrap_or(0) as u8,
                    action: MitigationAction::parse(item.get_str("action").unwrap_or("monitor")),
                    rate_limit_pps: item.get_u64("rate_limit_pps").unwrap_or(500) as u32,
                    created_at: item.get_u64("created_at").unwrap_or(0),
                    expires_at: item.get_u64("expires_at").unwrap_or(0),
                    packets_blocked: item.get_u64("packets_blocked").unwrap_or(0),
                    bytes_blocked: item.get_u64("bytes_blocked").unwrap_or(0),
                    rollback_token: item.get_str("rollback_token").unwrap_or("").into(),
                    audit_ref: item.get_str("audit_ref").unwrap_or("").into(),
                    enforcement_state: item.get_str("enforcement_state").unwrap_or("pending").into(),
                    active: item.get_bool("active").unwrap_or(false),
                });
            }
        }
        st
    }
}

pub fn default_adaptive_path() -> PathBuf {
    PathBuf::from(DEFAULT_ADAPTIVE_PATH)
}

pub fn probe_conntrack_pressure(warn_pct: u8, crit_pct: u8) -> Value {
    let count = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let max = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_max")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    match (count, max) {
        (Some(c), Some(m)) if m > 0 => {
            let pct = ((c as f64 / m as f64) * 100.0 * 100.0).round() / 100.0;
            let status = if pct >= crit_pct as f64 {
                "critical"
            } else if pct >= warn_pct as f64 {
                "warning"
            } else {
                "normal"
            };
            obj(vec![
                ("available", Value::Bool(true)),
                ("count", Value::Number(c as f64)),
                ("max", Value::Number(m as f64)),
                ("usage_pct", Value::Number(pct)),
                ("status", Value::String(status.into())),
            ])
        }
        _ => obj(vec![
            ("available", Value::Bool(false)),
            ("count", Value::Number(0.0)),
            ("max", Value::Number(0.0)),
            ("usage_pct", Value::Number(0.0)),
            ("status", Value::String("unavailable".into())),
        ]),
    }
}

pub fn probe_kernel_capabilities() -> Value {
    let kernel = fs::read_to_string("/proc/version").unwrap_or_default();
    let nft_ok = Command::new("nft").arg("--version").output().map(|o| o.status.success()).unwrap_or(false);
    let bpffs_ok = Path::new("/sys/fs/bpf").exists();
    let mut drivers = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for ent in entries.flatten().take(16) {
            let name = ent.file_name().to_string_lossy().to_string();
            if name == "lo" { continue; }
            let drv = fs::read_link(ent.path().join("device/driver"))
                .ok()
                .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
                .unwrap_or_else(|| "virtual".into());
            drivers.push(obj(vec![
                ("interface", Value::String(name)),
                ("driver", Value::String(drv)),
                ("generic_xdp", Value::Bool(bpffs_ok)),
                ("native_xdp", Value::Bool(false)), // conservative unless driver-verified
            ]));
        }
    }
    obj(vec![
        ("kernel_release", Value::String(kernel.split_whitespace().nth(2).unwrap_or("unknown").into())),
        ("nftables_available", Value::Bool(nft_ok)),
        ("bpffs_present", Value::Bool(bpffs_ok)),
        ("compatibility_fallback", Value::String("nftables".into())),
        ("interfaces", Value::Array(drivers)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_engine_distinguishes_flash_crowd_from_syn_flood_and_protects_admin() {
        let mut st = AdaptiveDefenseState::default();
        st.config.mode = AdaptiveMode::Autonomous;

        // Flash crowd: high pps, high source diversity, low invalid state -> no enforcement
        let flash = TrafficSignalSnapshot {
            ip_version: 4, protocol: "tcp".into(), src_ip: "198.51.100.10".into(), dst_ip: "203.0.113.5".into(),
            src_port: 54321, dst_port: 443, syn_ratio: 0.15, avg_pkt_len: 1200, pps: 9000, bps: 86_000_000,
            conn_rate_per_sec: 150, concurrent_conns: 2000, invalid_state_ratio: 0.02, direction: "ingress".into(),
            interface: "ens18".into(), vlan_id: None, source_diversity: 120, dst_concentration: 0.9,
            frag_ratio: 0.0, retrans_ratio: 0.01, ids_severity: 0, service_name: "https-portal".into(), auth_failures_per_min: 0,
        };
        let r_flash = st.evaluate_signal(&flash, 1000);
        assert_eq!(r_flash.get_str("threat_class"), Some("flash_crowd"));
        assert_eq!(r_flash.get_bool("auto_mitigated"), Some(false));

        // Protected management IP must never be auto-mitigated
        let mgmt = TrafficSignalSnapshot {
            src_ip: "10.120.1.50".into(), syn_ratio: 0.95, conn_rate_per_sec: 500, service_name: "ssh-admin".into(),
            ..flash.clone()
        };
        let r_mgmt = st.evaluate_signal(&mgmt, 1001);
        assert_eq!(r_mgmt.get_bool("protected_excluded"), Some(true));
        assert_eq!(r_mgmt.get_bool("auto_mitigated"), Some(false));

        // Real SYN flood on public service -> auto-mitigated with bounded TTL and valid nftables output
        let syn = TrafficSignalSnapshot {
            src_ip: "198.51.100.77".into(), dst_port: 80, syn_ratio: 0.95, conn_rate_per_sec: 800,
            service_name: "web-public".into(), ..flash
        };
        let r_syn = st.evaluate_signal(&syn, 1002);
        assert_eq!(r_syn.get_str("threat_class"), Some("syn_flood"));
        assert_eq!(r_syn.get_bool("auto_mitigated"), Some(true));
        let nft = st.render_nft_ruleset().unwrap();
        assert!(nft.contains("table inet aegis_adaptive_defense"));
        assert!(nft.contains("198.51.100.77"));
        assert!(nft.contains("limit rate over"));

        // Expiration + HA sync
        let ha_payload = st.export_ha_sync();
        let mut peer = AdaptiveDefenseState::default();
        assert_eq!(peer.apply_ha_sync(&ha_payload).unwrap(), 1);
        assert_eq!(peer.rules[0].interface, "ha-synced");
        assert_eq!(st.expire_rules(2000), 1);
        assert!(!st.rules[0].active);
    }
}
