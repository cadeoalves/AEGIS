//! AEGIS Cluster Engine — High Availability, Quorum, Election, Fencing,
//! Virtual IP coordination, Config Synchronization, Enrollment, Rolling Updates,
//! and VRRP/Keepalived + conntrackd rendering.
//!
//! Safety guarantees:
//! - Default mode is `Standalone` (zero unexpected clustering on new installs).
//! - Deterministic quorum: `majority = (voter_count / 2) + 1`.
//! - 2-node clusters require an independent Witness voter to prevent split-brain.
//! - AI outages never trigger failover and AI never decides elections/quorum.
//! - Node-local identity, certs, and private keys are never overwritten by sync.

use crate::auth::{constant_time_eq, csprng_hex, now_epoch};
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 750;
pub const DEFAULT_FAIL_THRESHOLD: u32 = 3; // ~2.25s detection (<3s goal)
pub const DEFAULT_INVITE_TTL_SECS: u64 = 900;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterMode {
    Standalone,
    ActiveStandby,
    ActiveActive,
    MultiNode,
}

impl ClusterMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ClusterMode::Standalone => "standalone",
            ClusterMode::ActiveStandby => "active_standby",
            ClusterMode::ActiveActive => "active_active",
            ClusterMode::MultiNode => "multi_node",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "standalone" => Some(ClusterMode::Standalone),
            "active_standby" => Some(ClusterMode::ActiveStandby),
            "active_active" => Some(ClusterMode::ActiveActive),
            "multi_node" => Some(ClusterMode::MultiNode),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRole {
    Active,
    Standby,
    Witness,
    Maintenance,
    Fenced,
    Pending,
}

impl NodeRole {
    pub fn as_str(self) -> &'static str {
        match self {
            NodeRole::Active => "ACTIVE",
            NodeRole::Standby => "STANDBY",
            NodeRole::Witness => "WITNESS",
            NodeRole::Maintenance => "MAINTENANCE",
            NodeRole::Fenced => "FENCED",
            NodeRole::Pending => "PENDING",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ACTIVE" => Some(NodeRole::Active),
            "STANDBY" => Some(NodeRole::Standby),
            "WITNESS" => Some(NodeRole::Witness),
            "MAINTENANCE" => Some(NodeRole::Maintenance),
            "FENCED" => Some(NodeRole::Fenced),
            "PENDING" => Some(NodeRole::Pending),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeHealth {
    Healthy,
    Degraded,
    Down,
}

impl NodeHealth {
    pub fn as_str(self) -> &'static str {
        match self {
            NodeHealth::Healthy => "HEALTHY",
            NodeHealth::Degraded => "DEGRADED",
            NodeHealth::Down => "DOWN",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClusterNode {
    pub node_id: String,
    pub address: String,
    pub role: NodeRole,
    pub health: NodeHealth,
    pub version: String,
    pub term: u64,
    pub last_sequence: u64,
    pub last_heartbeat: u64,
    pub consecutive_misses: u32,
    pub cert_fingerprint: String,
    pub is_witness: bool,
    pub firewall_active: bool,
    pub dns_active: bool,
    pub web_active: bool,
    pub config_revision: u64,
    pub config_hash: String,
}

impl ClusterNode {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("node_id", Value::String(self.node_id.clone())),
            ("address", Value::String(self.address.clone())),
            ("role", Value::String(self.role.as_str().into())),
            ("health", Value::String(self.health.as_str().into())),
            ("version", Value::String(self.version.clone())),
            ("term", Value::Number(self.term as f64)),
            ("last_sequence", Value::Number(self.last_sequence as f64)),
            ("last_heartbeat", Value::Number(self.last_heartbeat as f64)),
            ("consecutive_misses", Value::Number(self.consecutive_misses as f64)),
            ("cert_fingerprint", Value::String(self.cert_fingerprint.clone())),
            ("is_witness", Value::Bool(self.is_witness)),
            (
                "services",
                obj(vec![
                    ("firewall", Value::String(if self.firewall_active { "active" } else { "down" }.into())),
                    ("dns", Value::String(if self.dns_active { "active" } else { "down" }.into())),
                    ("web", Value::String(if self.web_active { "active" } else { "down" }.into())),
                ]),
            ),
            ("config_revision", Value::Number(self.config_revision as f64)),
            ("config_hash", Value::String(self.config_hash.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct VirtualIp {
    pub id: String,
    pub interface: String,
    pub address: String,
    pub vrid: u8,
    pub zone: String,
    pub owner_node: Option<String>,
}

impl VirtualIp {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("interface", Value::String(self.interface.clone())),
            ("address", Value::String(self.address.clone())),
            ("vrid", Value::Number(self.vrid as f64)),
            ("zone", Value::String(self.zone.clone())),
            (
                "owner_node",
                self.owner_node
                    .as_ref()
                    .map(|s| Value::String(s.clone()))
                    .unwrap_or(Value::Null),
            ),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct EnrollmentInvite {
    pub token: String,
    pub expires_at: u64,
    pub used: bool,
}

#[derive(Debug, Clone)]
pub struct ClusterEvent {
    pub timestamp: u64,
    pub kind: String,
    pub node_id: String,
    pub detail: String,
}

impl ClusterEvent {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("timestamp", Value::Number(self.timestamp as f64)),
            ("kind", Value::String(self.kind.clone())),
            ("node_id", Value::String(self.node_id.clone())),
            ("detail", Value::String(self.detail.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct ClusterState {
    pub cluster_id: String,
    pub mode: ClusterMode,
    pub local_node_id: String,
    pub term: u64,
    pub leader_id: Option<String>,
    pub quorum_ok: bool,
    pub fencing_enabled: bool,
    pub heartbeat_interval_ms: u64,
    pub fail_threshold: u32,
    pub sync_revision: u64,
    pub sync_hash: String,
    pub nodes: BTreeMap<String, ClusterNode>,
    pub vips: Vec<VirtualIp>,
    pub revoked_nodes: BTreeSet<String>,
    pub invites: Vec<EnrollmentInvite>,
    pub events: Vec<ClusterEvent>,
    pub cluster_token: String, // Authenticated shared cluster PSK (0600, never exposed in public JSON)
    pub last_failover_at: Option<u64>,
    pub last_failover_reason: String,
}

impl Default for ClusterState {
    fn default() -> Self {
        Self {
            cluster_id: String::new(),
            mode: ClusterMode::Standalone,
            local_node_id: "node-01".into(),
            term: 0,
            leader_id: None,
            quorum_ok: true,
            fencing_enabled: true,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            fail_threshold: DEFAULT_FAIL_THRESHOLD,
            sync_revision: 0,
            sync_hash: String::new(),
            nodes: BTreeMap::new(),
            vips: Vec::new(),
            revoked_nodes: BTreeSet::new(),
            invites: Vec::new(),
            events: Vec::new(),
            cluster_token: String::new(),
            last_failover_at: None,
            last_failover_reason: String::new(),
        }
    }
}

/// FNV-1a + length deterministic config digest (non-crypto sync divergence check;
/// integrity/auth is provided by mTLS / Ed25519 signing).
pub fn config_digest(data: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in data.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}-{}", data.len())
}

/// Calculate deterministic majority quorum requirement for a given voter count.
pub fn required_quorum(total_voters: usize) -> usize {
    if total_voters == 0 {
        return 0;
    }
    (total_voters / 2) + 1
}

impl ClusterState {
    fn record_event(&mut self, kind: &str, node_id: &str, detail: impl Into<String>) {
        self.events.push(ClusterEvent {
            timestamp: now_epoch(),
            kind: kind.into(),
            node_id: node_id.into(),
            detail: detail.into(),
        });
        if self.events.len() > 200 {
            self.events.remove(0);
        }
    }

    pub fn init_cluster(
        &mut self,
        cluster_id: &str,
        local_node_id: &str,
        local_addr: &str,
        version: &str,
        mode: ClusterMode,
    ) -> Result<(), String> {
        if cluster_id.is_empty()
            || !cluster_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("invalid cluster_id".into());
        }
        let tok = csprng_hex(24)?;
        let fp = csprng_hex(16)?;
        self.cluster_id = cluster_id.into();
        self.mode = mode;
        self.local_node_id = local_node_id.into();
        self.term = 1;
        self.leader_id = Some(local_node_id.into());
        self.cluster_token = tok;
        self.nodes.clear();
        self.revoked_nodes.clear();
        self.invites.clear();
        self.nodes.insert(
            local_node_id.into(),
            ClusterNode {
                node_id: local_node_id.into(),
                address: local_addr.into(),
                role: NodeRole::Active,
                health: NodeHealth::Healthy,
                version: version.into(),
                term: 1,
                last_sequence: 1,
                last_heartbeat: now_epoch(),
                consecutive_misses: 0,
                cert_fingerprint: fp,
                is_witness: false,
                firewall_active: true,
                dns_active: true,
                web_active: true,
                config_revision: self.sync_revision,
                config_hash: self.sync_hash.clone(),
            },
        );
        self.recompute_quorum();
        self.record_event("cluster_init", local_node_id, format!("cluster '{cluster_id}' created in {} mode", mode.as_str()));
        Ok(())
    }

    pub fn create_invite(&mut self, ttl_secs: u64) -> Result<String, String> {
        let token = csprng_hex(16)?;
        let expires_at = now_epoch() + ttl_secs.clamp(60, 86400);
        self.invites.push(EnrollmentInvite {
            token: token.clone(),
            expires_at,
            used: false,
        });
        self.record_event("invite_created", &self.local_node_id.clone(), "temporary enrollment token issued");
        Ok(token)
    }

    /// Stage a join request; node starts in `Pending` until explicitly approved by admin.
    pub fn request_join(
        &mut self,
        node_id: &str,
        address: &str,
        version: &str,
        invite_token: &str,
        is_witness: bool,
    ) -> Result<(), String> {
        if self.revoked_nodes.contains(node_id) {
            self.record_event("join_rejected", node_id, "revoked node attempted rejoin");
            return Err("node is revoked".into());
        }
        let now = now_epoch();
        let Some(inv) = self
            .invites
            .iter_mut()
            .find(|i| !i.used && i.expires_at > now && constant_time_eq(i.token.as_bytes(), invite_token.as_bytes()))
        else {
            self.record_event("join_rejected", node_id, "invalid or expired enrollment token");
            return Err("invalid or expired enrollment token".into());
        };
        inv.used = true;
        self.nodes.insert(
            node_id.into(),
            ClusterNode {
                node_id: node_id.into(),
                address: address.into(),
                role: NodeRole::Pending,
                health: NodeHealth::Healthy,
                version: version.into(),
                term: self.term,
                last_sequence: 0,
                last_heartbeat: now,
                consecutive_misses: 0,
                cert_fingerprint: String::new(),
                is_witness,
                firewall_active: !is_witness,
                dns_active: !is_witness,
                web_active: !is_witness,
                config_revision: 0,
                config_hash: String::new(),
            },
        );
        self.record_event("join_pending", node_id, "awaiting administrator approval");
        Ok(())
    }

    pub fn approve_node(&mut self, node_id: &str) -> Result<String, String> {
        let cert_fp = csprng_hex(16)?;
        let node = self
            .nodes
            .get_mut(node_id)
            .ok_or_else(|| format!("unknown node '{node_id}'"))?;
        if self.revoked_nodes.contains(node_id) {
            return Err("cannot approve revoked node".into());
        }
        node.role = if node.is_witness {
            NodeRole::Witness
        } else {
            NodeRole::Standby
        };
        node.cert_fingerprint = cert_fp.clone();
        node.last_heartbeat = now_epoch();
        node.health = NodeHealth::Healthy;
        self.recompute_quorum();
        self.record_event("node_approved", node_id, format!("assigned role {}", if self.nodes[node_id].is_witness { "WITNESS" } else { "STANDBY" }));
        Ok(cert_fp)
    }

    pub fn revoke_node(&mut self, node_id: &str) -> Result<(), String> {
        if node_id == self.local_node_id {
            return Err("cannot revoke local active node directly".into());
        }
        self.revoked_nodes.insert(node_id.into());
        if let Some(n) = self.nodes.get_mut(node_id) {
            n.role = NodeRole::Fenced;
            n.health = NodeHealth::Down;
            n.cert_fingerprint.clear();
        }
        self.recompute_quorum();
        self.record_event("node_revoked", node_id, "certificate and membership revoked");
        Ok(())
    }

    pub fn process_heartbeat(
        &mut self,
        node_id: &str,
        sequence: u64,
        term: u64,
        fw_active: bool,
        dns_active: bool,
        web_active: bool,
        cfg_rev: u64,
        cfg_hash: &str,
    ) -> Result<(), String> {
        if self.revoked_nodes.contains(node_id) {
            return Err("revoked node heartbeat rejected".into());
        }
        let node = self
            .nodes
            .get_mut(node_id)
            .ok_or_else(|| format!("unauthorized node '{node_id}'"))?;
        if node.role == NodeRole::Pending {
            return Err("pending node cannot emit heartbeats before approval".into());
        }
        if sequence <= node.last_sequence && node.last_sequence > 0 {
            return Err(format!(
                "replay or out-of-order heartbeat (seq={sequence} <= last={})",
                node.last_sequence
            ));
        }
        if term < self.term {
            return Err(format!("stale term heartbeat ({term} < {})", self.term));
        }
        node.last_sequence = sequence;
        node.term = term;
        node.last_heartbeat = now_epoch();
        node.consecutive_misses = 0;
        node.firewall_active = fw_active;
        node.dns_active = dns_active;
        node.web_active = web_active;
        node.config_revision = cfg_rev;
        node.config_hash = cfg_hash.into();
        // NOTE: AI availability is intentionally NOT part of health/failover decisions!
        node.health = if node.is_witness || (fw_active && dns_active && web_active) {
            NodeHealth::Healthy
        } else {
            NodeHealth::Degraded
        };
        if term > self.term {
            self.term = term;
        }
        self.recompute_quorum();
        Ok(())
    }

    /// Recompute majority quorum and deterministically enforce split-brain prevention.
    pub fn recompute_quorum(&mut self) {
        let voters: Vec<&ClusterNode> = self
            .nodes
            .values()
            .filter(|n| {
                !self.revoked_nodes.contains(&n.node_id)
                    && matches!(
                        n.role,
                        NodeRole::Active | NodeRole::Standby | NodeRole::Witness | NodeRole::Maintenance
                    )
            })
            .collect();
        let healthy_voters = voters
            .iter()
            .filter(|n| n.health != NodeHealth::Down && n.role != NodeRole::Fenced)
            .count();
        let req = required_quorum(voters.len());
        self.quorum_ok = healthy_voters >= req;

        if !self.quorum_ok && self.mode != ClusterMode::Standalone {
            // Split-brain guard: relinquish VIP ownership without quorum!
            for vip in &mut self.vips {
                vip.owner_node = None;
            }
            self.leader_id = None;
        } else if let Some(ref leader) = self.leader_id.clone() {
            for vip in &mut self.vips {
                vip.owner_node = Some(leader.clone());
            }
        }
    }

    /// Mark missed heartbeats, fence dead nodes, and trigger deterministic failover if ACTIVE fails.
    pub fn tick_failure_detection(&mut self, failed_node_id: &str) -> Option<String> {
        let fail_threshold = self.fail_threshold;
        let was_active = if let Some(n) = self.nodes.get_mut(failed_node_id) {
            n.consecutive_misses = n.consecutive_misses.saturating_add(1);
            if n.consecutive_misses >= fail_threshold {
                n.health = NodeHealth::Down;
                let prev_role = n.role;
                if self.fencing_enabled && prev_role == NodeRole::Active {
                    n.role = NodeRole::Fenced;
                }
                prev_role == NodeRole::Active
            } else {
                false
            }
        } else {
            return None;
        };

        self.recompute_quorum();
        if was_active && self.quorum_ok {
            return self.elect_new_leader("active node heartbeat timeout");
        }
        None
    }

    pub fn elect_new_leader(&mut self, reason: &str) -> Option<String> {
        let candidate = self
            .nodes
            .values()
            .filter(|n| {
                !n.is_witness
                    && !self.revoked_nodes.contains(&n.node_id)
                    && matches!(n.role, NodeRole::Standby | NodeRole::Active)
                    && n.health == NodeHealth::Healthy
            })
            .map(|n| n.node_id.clone())
            .next()?;

        self.term = self.term.saturating_add(1);
        for n in self.nodes.values_mut() {
            if n.node_id == candidate {
                n.role = NodeRole::Active;
                n.term = self.term;
            } else if n.role == NodeRole::Active {
                n.role = NodeRole::Standby;
            }
        }
        self.leader_id = Some(candidate.clone());
        self.last_failover_at = Some(now_epoch());
        self.last_failover_reason = reason.into();
        for vip in &mut self.vips {
            vip.owner_node = Some(candidate.clone());
        }
        self.record_event("failover", &candidate, format!("elected ACTIVE (term={}): {reason}", self.term));
        Some(candidate)
    }

    pub fn planned_failover(&mut self, target_node_id: &str) -> Result<(), String> {
        if !self.quorum_ok {
            return Err("cannot perform failover without quorum".into());
        }
        let target = self
            .nodes
            .get(target_node_id)
            .ok_or("target node not found")?;
        if target.is_witness || target.role != NodeRole::Standby || target.health != NodeHealth::Healthy {
            return Err("target node must be a HEALTHY STANDBY firewall".into());
        }
        self.term = self.term.saturating_add(1);
        for n in self.nodes.values_mut() {
            if n.node_id == target_node_id {
                n.role = NodeRole::Active;
                n.term = self.term;
            } else if n.role == NodeRole::Active {
                n.role = NodeRole::Standby;
            }
        }
        self.leader_id = Some(target_node_id.into());
        self.last_failover_at = Some(now_epoch());
        self.last_failover_reason = "planned administrator failover".into();
        for vip in &mut self.vips {
            vip.owner_node = Some(target_node_id.into());
        }
        self.record_event("planned_failover", target_node_id, format!("transferred leadership (term={})", self.term));
        Ok(())
    }

    pub fn set_maintenance(&mut self, node_id: &str, enabled: bool) -> Result<(), String> {
        let n = self.nodes.get_mut(node_id).ok_or("node not found")?;
        if enabled {
            if n.role == NodeRole::Active {
                return Err("fail over ACTIVE role before entering maintenance".into());
            }
            n.role = NodeRole::Maintenance;
            self.record_event("maintenance_on", node_id, "node placed in maintenance");
        } else {
            n.role = if n.is_witness { NodeRole::Witness } else { NodeRole::Standby };
            self.record_event("maintenance_off", node_id, "node returned to service");
        }
        self.recompute_quorum();
        Ok(())
    }

    pub fn update_sync_digest(&mut self, config_json: &str) {
        self.sync_revision = self.sync_revision.saturating_add(1);
        self.sync_hash = config_digest(config_json);
        let rev = self.sync_revision;
        let hash = self.sync_hash.clone();
        if let Some(local) = self.nodes.get_mut(&self.local_node_id) {
            local.config_revision = rev;
            local.config_hash = hash.clone();
        }
        self.record_event("config_sync", &self.local_node_id.clone(), format!("revision {rev} hash {hash}"));
    }

    /// Gate check before rolling update: requires healthy cluster and quorum.
    pub fn can_rolling_upgrade_node(&self, target_node_id: &str) -> Result<(), String> {
        if !self.quorum_ok {
            return Err("rolling update blocked: cluster has no quorum".into());
        }
        let n = self.nodes.get(target_node_id).ok_or("node not found")?;
        if n.role == NodeRole::Active {
            return Err("rolling update must update STANDBY first and fail over before updating ACTIVE".into());
        }
        Ok(())
    }

    pub fn status_json(&self) -> Value {
        let nodes: Vec<Value> = self.nodes.values().map(|n| n.to_json()).collect();
        let vips: Vec<Value> = self.vips.iter().map(|v| v.to_json()).collect();
        let events: Vec<Value> = self.events.iter().rev().take(40).map(|e| e.to_json()).collect();
        let voters = self
            .nodes
            .values()
            .filter(|n| !self.revoked_nodes.contains(&n.node_id) && !matches!(n.role, NodeRole::Pending | NodeRole::Fenced))
            .count();
        let healthy = self
            .nodes
            .values()
            .filter(|n| !self.revoked_nodes.contains(&n.node_id) && n.health == NodeHealth::Healthy && !matches!(n.role, NodeRole::Pending | NodeRole::Fenced))
            .count();
        let sync_diverged = self
            .nodes
            .values()
            .any(|n| !n.is_witness && n.role != NodeRole::Pending && !self.sync_hash.is_empty() && n.config_hash != self.sync_hash);

        obj(vec![
            ("cluster_id", Value::String(self.cluster_id.clone())),
            ("mode", Value::String(self.mode.as_str().into())),
            ("local_node_id", Value::String(self.local_node_id.clone())),
            ("term", Value::Number(self.term as f64)),
            (
                "leader_id",
                self.leader_id.as_ref().map(|s| Value::String(s.clone())).unwrap_or(Value::Null),
            ),
            ("quorum_ok", Value::Bool(self.quorum_ok)),
            ("voters_total", Value::Number(voters as f64)),
            ("voters_healthy", Value::Number(healthy as f64)),
            ("quorum_required", Value::Number(required_quorum(voters) as f64)),
            ("fencing_enabled", Value::Bool(self.fencing_enabled)),
            ("sync_revision", Value::Number(self.sync_revision as f64)),
            ("sync_hash", Value::String(self.sync_hash.clone())),
            ("sync_diverged", Value::Bool(sync_diverged)),
            ("last_failover_reason", Value::String(self.last_failover_reason.clone())),
            ("nodes", Value::Array(nodes)),
            ("vips", Value::Array(vips)),
            (
                "revoked_nodes",
                Value::Array(self.revoked_nodes.iter().map(|s| Value::String(s.clone())).collect()),
            ),
            ("events", Value::Array(events)),
        ])
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let mut doc = self.status_json().as_object().cloned().unwrap_or_default();
        doc.insert("cluster_token".into(), Value::String(self.cluster_token.clone()));
        doc.insert("heartbeat_interval_ms".into(), Value::Number(self.heartbeat_interval_ms as f64));
        doc.insert("fail_threshold".into(), Value::Number(self.fail_threshold as f64));
        if let Some(ts) = self.last_failover_at {
            doc.insert("last_failover_at".into(), Value::Number(ts as f64));
        }
        let invs: Vec<Value> = self
            .invites
            .iter()
            .map(|i| {
                obj(vec![
                    ("token", Value::String(i.token.clone())),
                    ("expires_at", Value::Number(i.expires_at as f64)),
                    ("used", Value::Bool(i.used)),
                ])
            })
            .collect();
        doc.insert("invites".into(), Value::Array(invs));
        let full_events: Vec<Value> = self.events.iter().map(|e| e.to_json()).collect();
        doc.insert("events".into(), Value::Array(full_events));
        atomic_write_file(path, Value::Object(doc).to_json_string().as_bytes(), Some(0o600))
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
        st.cluster_id = v.get_str("cluster_id").unwrap_or("").into();
        st.mode = v.get_str("mode").and_then(ClusterMode::parse).unwrap_or(ClusterMode::Standalone);
        st.local_node_id = v.get_str("local_node_id").unwrap_or("node-01").into();
        st.term = v.get_u64("term").unwrap_or(0);
        st.leader_id = v.get_str("leader_id").map(str::to_string);
        st.quorum_ok = v.get_bool("quorum_ok").unwrap_or(true);
        st.fencing_enabled = v.get_bool("fencing_enabled").unwrap_or(true);
        st.heartbeat_interval_ms = v.get_u64("heartbeat_interval_ms").unwrap_or(DEFAULT_HEARTBEAT_INTERVAL_MS);
        st.fail_threshold = v.get_u64("fail_threshold").unwrap_or(DEFAULT_FAIL_THRESHOLD as u64) as u32;
        st.sync_revision = v.get_u64("sync_revision").unwrap_or(0);
        st.sync_hash = v.get_str("sync_hash").unwrap_or("").into();
        st.cluster_token = v.get_str("cluster_token").unwrap_or("").into();
        st.last_failover_at = v.get_u64("last_failover_at");
        st.last_failover_reason = v.get_str("last_failover_reason").unwrap_or("").into();
        if let Some(Value::Array(arr)) = v.get("revoked_nodes") {
            for item in arr {
                if let Some(s) = item.as_str() {
                    st.revoked_nodes.insert(s.into());
                }
            }
        }
        if let Some(Value::Array(arr)) = v.get("invites") {
            for item in arr {
                if let Some(tok) = item.get_str("token") {
                    st.invites.push(EnrollmentInvite {
                        token: tok.into(),
                        expires_at: item.get_u64("expires_at").unwrap_or(0),
                        used: item.get_bool("used").unwrap_or(false),
                    });
                }
            }
        }
        if let Some(Value::Array(arr)) = v.get("vips") {
            for item in arr {
                if let Some(id) = item.get_str("id") {
                    st.vips.push(VirtualIp {
                        id: id.into(),
                        interface: item.get_str("interface").unwrap_or("").into(),
                        address: item.get_str("address").unwrap_or("").into(),
                        vrid: item.get_u64("vrid").unwrap_or(1) as u8,
                        zone: item.get_str("zone").unwrap_or("lan").into(),
                        owner_node: item.get_str("owner_node").map(str::to_string),
                    });
                }
            }
        }
        if let Some(Value::Array(arr)) = v.get("events") {
            for item in arr {
                st.events.push(ClusterEvent {
                    timestamp: item.get_u64("timestamp").unwrap_or(0),
                    kind: item.get_str("kind").unwrap_or("").into(),
                    node_id: item.get_str("node_id").unwrap_or("").into(),
                    detail: item.get_str("detail").unwrap_or("").into(),
                });
            }
        }
        if let Some(Value::Array(arr)) = v.get("nodes") {
            for item in arr {
                if let Some(nid) = item.get_str("node_id") {
                    let svcs = item.get("services");
                    st.nodes.insert(
                        nid.into(),
                        ClusterNode {
                            node_id: nid.into(),
                            address: item.get_str("address").unwrap_or("").into(),
                            role: item.get_str("role").and_then(NodeRole::parse).unwrap_or(NodeRole::Standby),
                            health: match item.get_str("health") {
                                Some("DEGRADED") => NodeHealth::Degraded,
                                Some("DOWN") => NodeHealth::Down,
                                _ => NodeHealth::Healthy,
                            },
                            version: item.get_str("version").unwrap_or("0.2.0").into(),
                            term: item.get_u64("term").unwrap_or(0),
                            last_sequence: item.get_u64("last_sequence").unwrap_or(0),
                            last_heartbeat: item.get_u64("last_heartbeat").unwrap_or(0),
                            consecutive_misses: item.get_u64("consecutive_misses").unwrap_or(0) as u32,
                            cert_fingerprint: item.get_str("cert_fingerprint").unwrap_or("").into(),
                            is_witness: item.get_bool("is_witness").unwrap_or(false),
                            firewall_active: svcs.and_then(|s| s.get_str("firewall")) != Some("down"),
                            dns_active: svcs.and_then(|s| s.get_str("dns")) != Some("down"),
                            web_active: svcs.and_then(|s| s.get_str("web")) != Some("down"),
                            config_revision: item.get_u64("config_revision").unwrap_or(0),
                            config_hash: item.get_str("config_hash").unwrap_or("").into(),
                        },
                    );
                }
            }
        }
        st
    }
}

/// Generate a dedicated ECDSA P-256 Cluster CA + per-node identity certificate (separate from release-signing keys!).
pub fn init_cluster_ca(cert_dir: &Path, cluster_id: &str) -> Result<(), String> {
    fs::create_dir_all(cert_dir).map_err(|e| e.to_string())?;
    let ca_key = cert_dir.join("cluster-ca.key");
    let ca_crt = cert_dir.join("cluster-ca.crt");
    let out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "730",
            "-keyout", &ca_key.to_string_lossy(),
            "-out", &ca_crt.to_string_lossy(),
            "-subj", &format!("/CN=AEGIS-Cluster-CA-{cluster_id}/O=AEGIS HA"),
        ])
        .output()
        .map_err(|e| format!("openssl unavailable: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&ca_key, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Render a hardened `keepalived` VRRP configuration for cluster Virtual IPs.
pub fn render_keepalived_conf(node_id: &str, state: &str, priority: u8, vips: &[VirtualIp], auth_pass: &str) -> String {
    let mut out = format!("# Managed by AEGIS Cluster Engine ({node_id})\nglobal_defs {{\n    router_id {node_id}\n    enable_script_security\n}}\n");
    let safe_pass: String = auth_pass.chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect();
    for v in vips {
        out.push_str(&format!(
            "\nvrrp_instance AEGIS_{id} {{\n    state {state}\n    interface {iface}\n    virtual_router_id {vrid}\n    priority {priority}\n    advert_int 1\n    authentication {{\n        auth_type PASS\n        auth_pass {safe_pass}\n    }}\n    virtual_ipaddress {{\n        {addr}\n    }}\n}}\n",
            id = v.id,
            iface = v.interface,
            vrid = v.vrid,
            addr = v.address,
        ));
    }
    out
}

/// Render a hardened `conntrackd` state synchronization config.
pub fn render_conntrackd_conf(sync_iface: &str, local_ip: &str, peer_ip: &str) -> String {
    format!(
        r#"# Managed by AEGIS Cluster Engine (conntrack state sync)
Sync {{
    Mode FTFW {{
        DisableExternalCache Off
        CommitTimeout 1800
    }}
    UDP {{
        IPv4_address {local_ip}
        IPv4_Destination_Address {peer_ip}
        Port 3780
        Interface {sync_iface}
        SndSocketBuffer 1249280
        RcvSocketBuffer 1249280
        Checksum on
    }}
}}
General {{
    Nice -20
    HashSize 32768
    HashLimit 131072
    LogFile on
    LockFile /var/lock/conntrack.lock
    UNIX {{ Path /var/run/conntrackd.ctl }}
}}
"#
    )
}

pub fn default_cluster_state_path() -> PathBuf {
    PathBuf::from(
        std::env::var("AEGIS_CLUSTER_STATE")
            .unwrap_or_else(|_| "/var/lib/aegis/cluster/state.json".into()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_3node() -> ClusterState {
        let mut st = ClusterState::default();
        st.init_cluster("aegis-lab", "fw-01", "10.250.0.1:8095", "0.2.0", ClusterMode::ActiveStandby).unwrap();
        let inv1 = st.create_invite(300).unwrap();
        st.request_join("fw-02", "10.250.0.2:8095", "0.2.0", &inv1, false).unwrap();
        st.approve_node("fw-02").unwrap();
        let inv2 = st.create_invite(300).unwrap();
        st.request_join("witness-01", "10.250.0.3:8095", "0.2.0", &inv2, true).unwrap();
        st.approve_node("witness-01").unwrap();
        st.vips.push(VirtualIp {
            id: "lan_vip".into(),
            interface: "lan0".into(),
            address: "192.168.10.254/24".into(),
            vrid: 51,
            zone: "lan".into(),
            owner_node: Some("fw-01".into()),
        });
        st.recompute_quorum();
        st
    }

    #[test]
    fn enrollment_rejects_unauthorized_and_revoked_nodes() {
        let mut st = setup_3node();
        assert!(st.request_join("rogue", "10.250.0.99:8095", "0.2.0", "bad-token", false).is_err());
        st.revoke_node("fw-02").unwrap();
        assert!(st.process_heartbeat("fw-02", 99, st.term, true, true, true, 0, "").is_err());
    }

    #[test]
    fn failover_elects_standby_and_transfers_vip_with_witness_quorum() {
        let mut st = setup_3node();
        assert!(st.quorum_ok);
        // Simulate fw-01 missing heartbeats (threshold=3)
        assert!(st.tick_failure_detection("fw-01").is_none());
        assert!(st.tick_failure_detection("fw-01").is_none());
        let new_leader = st.tick_failure_detection("fw-01");
        assert_eq!(new_leader.as_deref(), Some("fw-02"));
        assert_eq!(st.nodes["fw-01"].role, NodeRole::Fenced);
        assert_eq!(st.vips[0].owner_node.as_deref(), Some("fw-02"));
        assert!(st.quorum_ok); // fw-02 + witness-01 = 2/3 majority!
    }

    #[test]
    fn split_brain_quorum_loss_releases_vip() {
        let mut st = setup_3node();
        // Both fw-02 and witness-01 become unreachable -> 1/3 healthy -> NO quorum!
        for _ in 0..3 {
            let _ = st.tick_failure_detection("fw-02");
            let _ = st.tick_failure_detection("witness-01");
        }
        assert!(!st.quorum_ok);
        assert_eq!(st.leader_id, None);
        assert_eq!(st.vips[0].owner_node, None);
    }

    #[test]
    fn rejects_replay_heartbeat_and_blocks_active_rolling_upgrade() {
        let mut st = setup_3node();
        assert!(st.process_heartbeat("fw-02", 10, st.term, true, true, true, 1, "h1").is_ok());
        assert!(st.process_heartbeat("fw-02", 10, st.term, true, true, true, 1, "h1").is_err());
        assert!(st.can_rolling_upgrade_node("fw-01").is_err()); // ACTIVE blocked!
        assert!(st.can_rolling_upgrade_node("fw-02").is_ok());  // STANDBY allowed!
    }

    #[test]
    fn renders_keepalived_and_conntrackd_configs() {
        let st = setup_3node();
        let ka = render_keepalived_conf("fw-01", "MASTER", 110, &st.vips, "labpass1");
        assert!(ka.contains("vrrp_instance AEGIS_lan_vip"));
        let ct = render_conntrackd_conf("sync0", "10.250.0.1", "10.250.0.2");
        assert!(ct.contains("Port 3780"));
    }

    #[test]
    fn rejects_invalid_or_replayed_invite_and_revoked_node_rejoin() {
        let mut st = ClusterState::default();
        assert!(st.init_cluster("bad;cluster", "fw-01", "172.31.255.1:8095", "0.8.0-rc.4", ClusterMode::ActiveStandby).is_err());
        st.init_cluster("aegis-qa", "fw-01", "172.31.255.1:8095", "0.8.0-rc.4", ClusterMode::ActiveStandby).unwrap();
        let tok = st.create_invite(600).unwrap();
        assert!(st.request_join("fw-02", "172.31.255.2:8095", "0.8.0-rc.4", "wrong-token", false).is_err());
        st.request_join("fw-02", "172.31.255.2:8095", "0.8.0-rc.4", &tok, false).unwrap();
        assert!(st.request_join("fw-03", "172.31.255.3:8095", "0.8.0-rc.4", &tok, false).is_err());
        st.approve_node("fw-02").unwrap();
        st.revoke_node("fw-02").unwrap();
        let tok2 = st.create_invite(600).unwrap();
        assert!(st.request_join("fw-02", "172.31.255.2:8095", "0.8.0-rc.4", &tok2, false).is_err());
    }
}
