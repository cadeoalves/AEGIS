//! AEGIS HyperLayer L1–L10 — Proprietary security domain model (NOT official OSI L8–L10).
//! Computes transparent deterministic status from REAL Linux/AEGIS evidence;
//! unknown coverage NEVER counts as protected.
#![forbid(unsafe_code)]

use crate::json::{obj, Value};
use crate::telemetry::svc_state;
use std::path::Path;

const LAYER_IDS: [&str; 10] = ["L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "L9", "L10"];

fn fresh_sample(timestamp: u64, now: u64, max_age: u64) -> bool {
    timestamp <= now && now - timestamp <= max_age
}

pub fn status_json(
    users_configured: bool,
    tls_cert_present: bool,
    pqc_hybrid_ready: bool,
    cluster_quorum_ok: bool,
    ti_count: usize,
) -> Value {
    status_with_kernel(users_configured,tls_cert_present,pqc_hybrid_ready,cluster_quorum_ok,ti_count,None)
}

pub fn status_with_kernel(users_configured:bool,tls_cert_present:bool,pqc_hybrid_ready:bool,cluster_quorum_ok:bool,ti_count:usize,kernel_table:Option<bool>) -> Value {
    // Service manager state is not evidence that the kernel table exists.
    let nft = kernel_table==Some(true);
    let net_state=match kernel_table {Some(true)=>"partial",Some(false)=>"degraded",None=>"unknown"};
    let net_evidence=match kernel_table {Some(true)=>"AEGIS kernel nftables table observed through privileged IPC",Some(false)=>"AEGIS kernel nftables table missing",None=>"Kernel table not verified; service state is insufficient"};
    let fw_agent = svc_state("aegis-fw-agent") == "active";
    let dns = svc_state("unbound") == "active" || svc_state("aegis-dns-proxy") == "active";
    let guard = std::fs::read_to_string("/var/lib/aegis/dns_shield/enforcement.json").ok()
        .and_then(|v|crate::json::parse(&v).ok())
        .filter(|v|v.get_u64("timestamp").map(|ts|fresh_sample(ts, crate::auth::now_epoch(), 120)).unwrap_or(false))
        .and_then(|v|v.get_bool("redirect_verified")).unwrap_or(false);
    let suricata = svc_state("suricata") == "active";
    let nginx = svc_state("nginx") == "active";
    let trust_root = Path::new("/etc/aegis/trust/root.pub").exists();
    let protocols = Path::new("/etc/aegis/protocols.toml").exists();

    let layer = |id: &str, name: &str, domain: &str, state: &str, evidence: &str, limits: &str, score: Option<u32>| {
        obj(vec![
            ("id", Value::String(id.into())),
            ("name", Value::String(name.into())),
            ("domain", Value::String(domain.into())),
            ("state", Value::String(state.into())),
            ("status", Value::String(state.into())),
            ("evidence", Value::String(evidence.into())),
            ("limitations", Value::String(limits.into())),
            ("coverage_score", score.map(|s| Value::Number(s as f64)).unwrap_or(Value::Null)),
        ])
    };

    let layers = vec![
        layer("L1", "Physical", "osi_ref", "observed", "Interface inventory available through Linux sysfs", "Physical switch enforcement not measured", None),
        layer("L2", "Data Link", "osi_ref", "observed", "VLAN/bridge and neighbor inventory available", "VLAN isolation and 802.1X not verified by this check", None),
        layer("L3", "Network", "osi_ref", net_state, net_evidence, "Kernel table presence is not end-to-end NAT or routing validation", if nft {Some(50)}else{None}),
        layer("L4", "Transport", "osi_ref", net_state, net_evidence, "Stateful policy, transport isolation and QoS require traffic tests", if nft {Some(40)}else{None}),
        layer("L5", "Session", "osi_ref", if users_configured {"partial"}else{"unknown"}, if users_configured {"Local administrative users configured"}else{"Administrative setup incomplete"}, "Session expiration, MFA and pass-through traffic require separate tests", if users_configured {Some(45)}else{None}),
        layer("L6", "Presentation", "osi_ref", if nginx && tls_cert_present {"partial"}else{"unknown"}, if nginx && tls_cert_present {"nginx active and server certificate present"}else{"Web TLS certificate or server not verified"}, "Certificate validity, handshake and cipher policy require live probes; no indiscriminate TLS interception", if nginx && tls_cert_present {Some(45)}else{None}),
        layer("L7", "Application", "osi_ref", if dns && guard {"partial"}else if dns {"observed"}else{"degraded"}, if guard && dns {"Active DNS resolver and recent DNS enforcement canary report"}else if dns {"DNS resolver active; enforcement not verified"}else{"DNS resolver not active"}, if suricata {"Suricata service active; IPS prevention and encrypted traffic not verified"}else{"Suricata inactive; arbitrary DoH/ECH/QUIC inspection not verified"}, if dns && guard {Some(60)}else{None}),
        layer("L8", "Context & Behavior", "aegis_domain", if ti_count > 0 {"partial"}else{"unknown"}, if ti_count>0 {"Threat intelligence indicators present in local state"}else{"No threat intelligence indicators observed"}, "Indicator inventory is not proof of enforcement or behavior detection", if ti_count>0 {Some(35)}else{None}),
        layer("L9", "Trust & Identity", "aegis_domain", if trust_root && pqc_hybrid_ready {"partial"}else if trust_root {"observed"}else{"unknown"}, if trust_root && pqc_hybrid_ready && cluster_quorum_ok {"Trust root present, hybrid crypto capability and cluster quorum reported"}else if trust_root {"Public update verification key present"}else{"Update trust root not observed"}, "Signature validation, MFA and HA failover require separate tests", if trust_root && pqc_hybrid_ready {Some(45)}else{None}),
        layer("L10", "Intelligence & Governance", "aegis_domain", if fw_agent && protocols {"partial"}else if fw_agent {"observed"}else{"unknown"}, if fw_agent && protocols {"Firewall agent active and protocol configuration present"}else if fw_agent {"Firewall agent active"}else{"Firewall agent not active"}, "Provider availability, autonomous decisions, audit and rollback require separate validation", if fw_agent && protocols {Some(40)}else{None}),

    ];

    let scores: Vec<u64> = layers.iter().filter_map(|l| l.get_u64("coverage_score")).collect();
    let avg = scores.iter().sum::<u64>() / layers.len() as u64;
    obj(vec![
        ("model", Value::String("AEGIS HyperLayer L1-L10 (L8-L10 are AEGIS security domains, not official OSI layers)".into())),
        ("deterministic_score", Value::Number(avg as f64)),
        ("max_score", Value::Number(100.0)),
        ("unknown_counts_as_protected", Value::Bool(false)),
        ("layers", Value::Array(layers)),
    ])
}


/// Local-only inventory. A configured object is not proof of kernel enforcement.
/// Never pass this inventory to a provider: only monitor_evidence may leave AEGIS.
pub fn interface_inventory(
    live: &[crate::network::DiscoveredInterface],
    configured: &[(String, String, String, bool)],
    vips: &[(String, String, String, bool)],
    timestamp: u64,
) -> Value {
    let reliable = !live.is_empty();
    let mut rows = Vec::new();
    for i in live {
        let config = configured.iter().find(|c| c.0 == i.name);
        let kind = config.map(|c| c.1.as_str()).filter(|k| *k != "link").unwrap_or_else(|| {
            if i.name == "lo" { "loopback" }
            else if Path::new("/sys/class/net").join(&i.name).join("bridge").is_dir() { "bridge" }
            else if Path::new("/sys/class/net").join(&i.name).join("bonding").is_dir() { "bond" }
            else if Path::new("/proc/net/vlan").join(&i.name).is_file() { "vlan" }
            else if i.driver == "virtual" { "virtual" } else { "link" }
        });
        let state = match i.operstate.to_ascii_lowercase().as_str() {
            "up" => "up", "down" => "down", "dormant" => "dormant",
            "lowerlayerdown" => "lowerlayerdown", _ => "unknown",
        };
        rows.push(obj(vec![
            ("name", Value::String(i.name.clone())), ("kind", Value::String(kind.into())),
            ("role", Value::String(config.map(|c| c.2.clone()).unwrap_or_default())),
            ("state", Value::String(state.into())), ("observed", Value::Bool(true)),
            ("enabled", config.map(|c| Value::Bool(c.3)).unwrap_or(Value::Null)),
            ("rx_bytes", Value::Number(i.rx_bytes as f64)), ("tx_bytes", Value::Number(i.tx_bytes as f64)),
            ("rx_errors", Value::Number(i.rx_errors as f64)), ("tx_errors", Value::Number(i.tx_errors as f64)),
            ("rx_dropped", Value::Number(i.rx_dropped as f64)), ("tx_dropped", Value::Number(i.tx_dropped as f64)),
        ]));
    }
    for (name, kind, role, enabled) in configured {
        if live.iter().any(|i| i.name == *name) { continue; }
        rows.push(obj(vec![("name", Value::String(name.clone())), ("kind", Value::String(kind.clone())),
            ("role", Value::String(role.clone())), ("state", Value::String(if reliable { "not_observed" } else { "unknown" }.into())),
            ("enabled", Value::Bool(*enabled)), ("observed", Value::Bool(false))]));
    }
    // A VIP is an address on an interface, not a separate Linux link.
    fn cidr_parts(s: &str) -> Option<(std::net::IpAddr, u8)> {
        let (addr, prefix) = s.split_once('/')?;
        Some((addr.parse().ok()?, prefix.parse().ok()?))
    }
    for (id, interface, cidr, enabled) in vips {
        let wanted = cidr_parts(cidr);
        let observed = wanted.is_some() && live.iter().filter(|i| i.name == *interface)
            .any(|i| i.ipv4.iter().chain(i.ipv6.iter()).any(|a| cidr_parts(a) == wanted));
        rows.push(obj(vec![("name", Value::String(id.clone())), ("kind", Value::String("vip".into())),
            ("role", Value::String(interface.clone())), ("state", Value::String(if observed { "observed" } else { "unverified" }.into())),
            ("enabled", Value::Bool(*enabled)), ("observed", Value::Bool(observed))]));
    }
    // Down links may be intentionally disabled; only absence of a configured
    // enabled link is reported as an aggregate concern. No protection claim.
    let missing = reliable && configured.iter().any(|c| c.3 && !live.iter().any(|i| i.name == c.0));
    // Explicitly enabled configured objects must be observed. Unknown link
    // state is not treated as failure (e.g. loopback and virtual devices).
    let down = reliable && configured.iter().any(|c| c.3 && live.iter().any(|i|
        i.name == c.0 && matches!(i.operstate.to_ascii_lowercase().as_str(), "down" | "lowerlayerdown")));
    let missing_vip = reliable && vips.iter().any(|(id, _, _, enabled)| *enabled &&
        !rows.iter().any(|r| r.get_str("kind") == Some("vip") &&
            r.get_str("name") == Some(id.as_str()) && r.get_bool("observed") == Some(true)));
    let state = if !reliable { "unknown" } else if missing || down || missing_vip { "degraded" } else { "observed" };
    obj(vec![("timestamp", Value::Number(timestamp as f64)), ("state", Value::String(state.into())),
        ("rows", Value::Array(rows)), ("scope", Value::String("all_current_and_future".into()))])
}

/// Explicit opt-in for read-only layer analysis by the official Gemini API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorConfig {
    pub layers: Vec<String>,
    pub interval_secs: u64,
}
impl Default for MonitorConfig {
    fn default() -> Self { Self { layers: Vec::new(), interval_secs: 3600 } }
}
impl MonitorConfig {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let entries = v.get("layers").and_then(Value::as_array).ok_or("layers must be an array")?;
        if entries.len() > 10 { return Err("select at most ten layers".into()); }
        let mut layers = Vec::new();
        for entry in entries {
            let id = entry.as_str().ok_or("invalid layer identifier")?;
            if !LAYER_IDS.contains(&id) || layers.iter().any(|x| x == id) {
                return Err("invalid or duplicate layer identifier".into());
            }
            layers.push(id.to_string());
        }
        let interval_secs = v.get_u64("interval_secs").ok_or("interval_secs is required")?;
        if !(900..=86400).contains(&interval_secs) { return Err("interval must be 900–86400 seconds".into()); }
        Ok(Self { layers, interval_secs })
    }
    pub fn to_json(&self) -> Value {
        obj(vec![("layers", Value::Array(self.layers.iter().cloned().map(Value::String).collect())),
            ("interval_secs", Value::Number(self.interval_secs as f64))])
    }
    pub fn load(dir: &Path) -> Self {
        std::fs::read_to_string(dir.join("hyperlayer-monitor.json")).ok()
            .and_then(|s| crate::json::parse(&s).ok()).and_then(|v| Self::from_json(&v).ok()).unwrap_or_default()
    }
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        crate::store::atomic_write_file(&dir.join("hyperlayer-monitor.json"), self.to_json().to_json_string().as_bytes(), Some(0o600)).map_err(|e| e.to_string())
    }
}
#[derive(Debug)]
pub struct MonitorState {
    pub config: MonitorConfig,
    pub generation: u64,
    pub last_attempt: u64,
    pub running: bool,
    pub last_report: Value,
    pub run_state: String,
    pub interface_sample: Value,
}
impl MonitorState {
    pub fn load(dir: &Path) -> Self {
        let last_attempt = std::fs::read_to_string(dir.join("hyperlayer-monitor-last-attempt")).ok()
            .and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
        Self { config: MonitorConfig::load(dir), generation: 0, last_attempt,
            running: false, last_report: Value::Null, run_state: "idle".into(), interface_sample: Value::Null }
    }
    pub fn to_json(&self) -> Value {
        obj(vec![("config", self.config.to_json()), ("last_attempt", Value::Number(self.last_attempt as f64)),
            ("running", Value::Bool(self.running)), ("state", Value::String(self.run_state.clone())),
            ("last_report", self.last_report.clone()), ("interface_sample", self.interface_sample.clone())])
    }
    pub fn update(&mut self, config: MonitorConfig) {
        self.config = config; self.generation = self.generation.wrapping_add(1);
        self.last_report = Value::Null; self.run_state = "idle".into();
    }
    pub fn due(&self, now: u64) -> bool {
        !self.running && !self.config.layers.is_empty()
            && (self.last_attempt == 0 || now.saturating_sub(self.last_attempt) >= self.config.interval_secs)
    }
}
/// Output is deliberately constrained to enumerated layer IDs, states and
/// numeric coverage. No free-text system strings, private addresses or logs.
pub fn monitor_evidence(status: &Value, selected: &[String]) -> Value {
    monitor_evidence_with_inventory(status, selected, &Value::Null)
}
pub fn monitor_evidence_with_inventory(status: &Value, selected: &[String], local_inventory: &Value) -> Value {
    let now = crate::auth::now_epoch();
    let input = status.get("layers").and_then(Value::as_array);
    // Canonical enumeration is the outbound boundary: invalid IDs and
    // ambiguous duplicate rows cannot introduce arbitrary data.
    let rows = LAYER_IDS.iter().filter(|id| selected.iter().any(|x| x == **id)).map(|id| {
        let mut matches = input.into_iter().flatten().filter(|l| l.get_str("id") == Some(*id));
        let layer = matches.next().filter(|_| matches.next().is_none());
        let state_source = if layer.is_none() {
            Some("unknown")
        } else if matches!(*id, "L1" | "L2") && !matches!(local_inventory, Value::Null) {
            if local_inventory.get_u64("timestamp").map(|ts| fresh_sample(ts, now, 90)).unwrap_or(false) {
                local_inventory.get_str("state")
            } else { Some("unknown") }
        } else { layer.and_then(|l| l.get_str("state")) };
        let state = match state_source {
            Some("partial") => "partial", Some("observed") => "observed",
            Some("degraded") => "degraded", _ => "unknown",
        };
        let score = if state == "partial" {
            layer.and_then(|l| l.get_u64("coverage_score")).filter(|n| *n <= 100)
                .map(|n| Value::Number(n as f64)).unwrap_or(Value::Null)
        } else { Value::Null };
        obj(vec![("id", Value::String((*id).into())), ("state", Value::String(state.into())),
            ("coverage_score", score)])
    }).collect();
    Value::Array(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitor_selection_and_payload_are_restricted() {
        assert!(MonitorConfig::default().layers.is_empty());
        assert!(MonitorConfig::from_json(&crate::json::parse(r#"{"layers":["L2","L10"],"interval_secs":900}"#).unwrap()).is_ok());
        assert!(MonitorConfig::from_json(&crate::json::parse(r#"{"layers":["L2","L2"],"interval_secs":900}"#).unwrap()).is_err());
        assert!(MonitorConfig::from_json(&crate::json::parse(r#"{"layers":["L11"],"interval_secs":900}"#).unwrap()).is_err());
        assert!(MonitorConfig::from_json(&crate::json::parse(r#"{"layers":["L2"],"interval_secs":5}"#).unwrap()).is_err());
        let status = crate::json::parse(r#"{"layers":[{"id":"L2","state":"observed","coverage_score":null,"evidence":"private data"},{"id":"L3","state":"partial","coverage_score":50}]}"#).unwrap();
        let data = monitor_evidence(&status, &["L2".into()]);
        let rows = data.as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get_str("id"), Some("L2"));
        assert!(rows[0].get("evidence").is_none());
        assert!(!data.to_json_string().contains("private data"));
    }
    #[test]
    fn inventory_tracks_new_links_missing_config_and_vips_without_exporting_details() {
        let link = |name: &str| crate::network::DiscoveredInterface {
            name: name.into(), mac: String::new(), mtu: 1500, operstate: "up".into(), carrier: true,
            driver: "virtual".into(), speed_mbps: None, duplex: String::new(),
            rx_bytes: 10, tx_bytes: 20, rx_errors: 1, tx_errors: 0, rx_dropped: 0, tx_dropped: 0,
            ipv4: vec!["192.0.2.10/24".into()], ipv6: vec![],
        };
        let configs = vec![("private-link".into(), "vlan".into(), "LAN".into(), true)];
        let vips = vec![("private-vip".into(), "private-link".into(), "192.0.2.10/24".into(), true)];
        let now = crate::auth::now_epoch();
        let initial = interface_inventory(&[link("other")], &configs, &vips, now);
        assert_eq!(initial.get_str("state"), Some("degraded"));
        let next = interface_inventory(&[link("other"), link("private-link")], &configs, &vips, now);
        assert_eq!(next.get_str("state"), Some("observed"));
        let mut down = link("private-link");
        down.operstate = "down".into();
        assert_eq!(interface_inventory(&[down], &configs, &vips, now).get_str("state"), Some("degraded"));
        let mut no_vip = link("private-link");
        no_vip.ipv4.clear();
        assert_eq!(interface_inventory(&[no_vip], &configs, &vips, now).get_str("state"), Some("degraded"));
        let rows = next.get("rows").unwrap().as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().any(|r| r.get_str("name") == Some("private-vip") && r.get_bool("observed") == Some(true)));
        let status = crate::json::parse(r#"{"layers":[{"id":"L1","state":"observed","coverage_score":null},{"id":"L2","state":"observed","coverage_score":null}]}"#).unwrap();
        let payload = monitor_evidence_with_inventory(&status, &["L1".into(),"L2".into()], &initial);
        let wire = payload.to_json_string();
        assert!(wire.contains("degraded"));
        assert!(!wire.contains("private") && !wire.contains("192.0.2.") && !wire.contains("rx_errors"));
        let stale = interface_inventory(&[link("other")], &configs, &vips, now.saturating_sub(120));
        let payload = monitor_evidence_with_inventory(&status, &["L1".into()], &stale);
        assert_eq!(payload.as_array().unwrap()[0].get_str("state"), Some("unknown"));
    }
    #[test]
    fn outbound_contract_rejects_noncanonical_duplicate_and_future_evidence() {
        let now = crate::auth::now_epoch();
        assert!(!fresh_sample(now + 1, now, 90));
        assert!(fresh_sample(now - 90, now, 90));
        assert!(!fresh_sample(now - 91, now, 90));
        let status = crate::json::parse(r#"{"layers":[{"id":"private-name","state":"partial","coverage_score":99},{"id":"L1","state":"partial","coverage_score":99},{"id":"L2","state":"partial","coverage_score":55},{"id":"L2","state":"partial","coverage_score":55},{"id":"L3","state":"degraded","coverage_score":99}]}"#).unwrap();
        let future = obj(vec![("timestamp", Value::Number((now + 100) as f64)), ("state", Value::String("partial".into()))]);
        let payload = monitor_evidence_with_inventory(&status, &["private-name".into(),"L1".into(),"L2".into(),"L3".into(),"L4".into()], &future);
        let rows = payload.as_array().unwrap();
        assert_eq!(rows.len(), 4);
        assert!(!payload.to_json_string().contains("private-name"));
        for row in rows { assert!(row.get_u64("coverage_score").is_none()); }
        assert_eq!(rows[0].get_str("state"), Some("unknown"));
        assert_eq!(rows[1].get_str("state"), Some("unknown"));
        assert_eq!(rows[2].get_str("state"), Some("degraded"));
        assert_eq!(rows[3].get_str("state"), Some("unknown"));
    }
    #[test]
    fn exposes_ten_layers_with_honest_disclaimer() {
        let j = status_json(true, true, true, true, 0);
        assert_eq!(j.get("layers").unwrap().as_array().unwrap().len(), 10);
        assert_eq!(j.get_bool("unknown_counts_as_protected"), Some(false));
        let ls=j.get("layers").unwrap().as_array().unwrap();
        assert_eq!(ls[2].get_str("state"),Some("unknown"));
        assert_eq!(ls[2].get_str("status"),Some("unknown"));
        assert!(ls[2].get_u64("coverage_score").is_none());
        let verified=status_with_kernel(true,true,true,true,0,Some(true));
        assert_eq!(verified.get("layers").unwrap().as_array().unwrap()[2].get_str("status"),Some("partial"));
        let sum: u64=ls.iter().filter_map(|l|l.get_u64("coverage_score")).sum();
        assert_eq!(j.get_u64("deterministic_score"),Some(sum/10));
    }
}
