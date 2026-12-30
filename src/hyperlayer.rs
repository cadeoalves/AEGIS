//! AEGIS HyperLayer L1–L10 — Proprietary security domain model (NOT official OSI L8–L10).
//! Computes transparent deterministic status from REAL Linux/AEGIS evidence;
//! unknown coverage NEVER counts as protected.
#![forbid(unsafe_code)]

use crate::json::{obj, Value};
use crate::telemetry::svc_state;
use std::path::Path;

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
        .filter(|v|v.get_u64("timestamp").map(|ts|crate::auth::now_epoch().saturating_sub(ts)<=120).unwrap_or(false))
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

#[cfg(test)]
mod tests {
    use super::*;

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
