//! Security Operations Center (SOC) aggregator & deterministic Security Score (0–100).
//! Never fabricates alerts, threats, or scores: every point reflects a real check.
#![forbid(unsafe_code)]

use crate::json::{obj, Value};
use std::path::Path;
use std::process::Command;

pub struct SocCheck {
    pub id: &'static str,
    pub label: &'static str,
    pub weight: u32,
    pub passed: bool,
    pub detail: String,
}

fn svc_active(name: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", name])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn compute_security_score(
    users_configured: bool,
    tls_cert_present: bool,
    pqc_hybrid_ready: bool,
    cluster_quorum_ok: bool,
    ids_active: bool,
    threat_feeds_count: usize,
) -> Value {
    let nft_active = svc_active("nftables");
    let fw_agent_active = svc_active("aegis-fw-agent");
    let dns_active = svc_active("aegis-dns-proxy");
    let nginx_active = svc_active("nginx");
    let updater_root = Path::new("/etc/aegis/trust/root.pub").exists();
    let protocols_toml = Path::new("/etc/aegis/protocols.toml").exists();

    let checks = vec![
        SocCheck { id: "nftables", label: "Firewall nftables ativo", weight: 20, passed: nft_active, detail: if nft_active { "active" } else { "inactive" }.into() },
        SocCheck { id: "fw_agent", label: "Separação de privilégios IPC (aegis-fw-agent)", weight: 10, passed: fw_agent_active, detail: if fw_agent_active { "active" } else { "inactive" }.into() },
        SocCheck { id: "tls", label: "HTTPS TLS 1.2/1.3 (nginx + certificado)", weight: 15, passed: nginx_active && tls_cert_present, detail: if nginx_active && tls_cert_present { "configured" } else { "incomplete" }.into() },
        SocCheck { id: "auth", label: "Administrador configurado (sem senha padrão)", weight: 10, passed: users_configured, detail: if users_configured { "configured" } else { "needs_setup" }.into() },
        SocCheck { id: "dns", label: "DNS Intelligence ativo", weight: 10, passed: dns_active, detail: if dns_active { "active" } else { "inactive" }.into() },
        SocCheck { id: "updates", label: "Raiz de confiança AGP presente", weight: 10, passed: updater_root, detail: if updater_root { "present" } else { "missing" }.into() },
        SocCheck { id: "protocols", label: "Registro /etc/aegis/protocols.toml presente", weight: 5, passed: protocols_toml, detail: if protocols_toml { "present" } else { "missing" }.into() },
        SocCheck { id: "pqc", label: "OpenSSL 3.5+ híbrido pós-quântico (X25519MLKEM768 + ML-DSA-65)", weight: 5, passed: pqc_hybrid_ready, detail: if pqc_hybrid_ready { "available" } else { "unavailable" }.into() },
        SocCheck { id: "cluster", label: "Cluster Quorum OK", weight: 5, passed: cluster_quorum_ok, detail: if cluster_quorum_ok { "ok" } else { "degraded" }.into() },
        SocCheck { id: "ids", label: "Suricata IDS/IPS ativo", weight: 5, passed: ids_active, detail: if ids_active { "active" } else { "inactive" }.into() },
        SocCheck { id: "ti", label: "Indicadores Threat Intelligence carregados", weight: 5, passed: threat_feeds_count > 0, detail: format!("{threat_feeds_count} indicators") },
    ];
    let score: u32 = checks.iter().filter(|c| c.passed).map(|c| c.weight).sum();
    let max_score: u32 = checks.iter().map(|c| c.weight).sum();
    obj(vec![
        ("score", Value::Number(score as f64)),
        ("max_score", Value::Number(max_score as f64)),
        ("checks", Value::Array(checks.into_iter().map(|c| obj(vec![
            ("id", Value::String(c.id.into())),
            ("label", Value::String(c.label.into())),
            ("weight", Value::Number(c.weight as f64)),
            ("passed", Value::Bool(c.passed)),
            ("detail", Value::String(c.detail)),
        ])).collect())),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_is_deterministic_and_bounded() {
        let j = compute_security_score(true, true, true, true, false, 0);
        let s = j.get_u64("score").unwrap();
        assert!(s <= 100);
        assert_eq!(j.get_u64("max_score"), Some(100));
    }
}
