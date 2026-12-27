//! Local On-Premises Monitoring (Prometheus exposition, Zabbix template export,
//! SNMPv3/Syslog TLS config) and dry-run migration assistant (OPNsense/pfSense/nftables/iptables).
#![forbid(unsafe_code)]

use crate::json::{obj, Value};

pub fn render_prometheus_metrics(version: &str, uptime_secs: u64, cluster_quorum_ok: bool, users_configured: bool, ti_count: usize) -> String {
    format!(
        "# HELP aegis_build_info AEGIS AI Firewall build metadata\n\
         # TYPE aegis_build_info gauge\n\
         aegis_build_info{{version=\"{version}\",mode=\"on_premises\"}} 1\n\
         # HELP aegis_uptime_seconds Process uptime in seconds\n\
         # TYPE aegis_uptime_seconds gauge\n\
         aegis_uptime_seconds {uptime_secs}\n\
         # HELP aegis_cluster_quorum_ok 1 when cluster quorum is healthy\n\
         # TYPE aegis_cluster_quorum_ok gauge\n\
         aegis_cluster_quorum_ok {}\n\
         # HELP aegis_admin_configured 1 when initial administrator account exists\n\
         # TYPE aegis_admin_configured gauge\n\
         aegis_admin_configured {}\n\
         # HELP aegis_threat_intel_indicators Loaded deduplicated threat indicators\n\
         # TYPE aegis_threat_intel_indicators gauge\n\
         aegis_threat_intel_indicators {ti_count}\n",
        if cluster_quorum_ok { 1 } else { 0 },
        if users_configured { 1 } else { 0 },
    )
}

pub fn zabbix_template_json() -> Value {
    obj(vec![
        ("zabbix_export", obj(vec![
            ("version", Value::String("7.0".into())),
            ("templates", Value::Array(vec![obj(vec![
                ("template", Value::String("AEGIS AI Firewall HTTP API".into())),
                ("name", Value::String("AEGIS AI Firewall (On-Premises)".into())),
                ("items", Value::Array(vec![
                    obj(vec![("name", Value::String("AEGIS Uptime".into())), ("key", Value::String("aegis.uptime".into())), ("type", Value::String("HTTP_AGENT".into()))]),
                    obj(vec![("name", Value::String("AEGIS Cluster Quorum".into())), ("key", Value::String("aegis.cluster.quorum".into())), ("type", Value::String("HTTP_AGENT".into()))]),
                    obj(vec![("name", Value::String("AEGIS Security Score".into())), ("key", Value::String("aegis.soc.score".into())), ("type", Value::String("HTTP_AGENT".into()))]),
                ])),
            ])])),
        ])),
    ])
}

/// Assisted dry-run migration analyzer: never auto-applies incompatible rules!
pub fn analyze_migration_source(format: &str, raw_config: &str) -> Value {
    let lines = raw_config.lines().count();
    let lower = raw_config.to_ascii_lowercase();
    let (detected_rules, warnings): (usize, Vec<Value>) = match format {
        "opnsense" | "pfsense" => (
            lower.matches("<rule>").count(),
            vec![
                Value::String("Manual validation required before importing aliases/NAT/rules.".into()),
                Value::String("Interface names must be remapped to target Linux NICs.".into()),
            ],
        ),
        "nftables" => (
            lower.matches("accept").count() + lower.matches("drop").count() + lower.matches("reject").count(),
            vec![Value::String("Review priority/table collisions against inet aegis / inet aegis_mgmt.".into())],
        ),
        "iptables" => (
            raw_config.lines().filter(|l| l.trim_start().starts_with("-A ")).count(),
            vec![Value::String("iptables-nft review required; legacy modules may not map 1:1.".into())],
        ),
        _ => (0, vec![Value::String("Unsupported format (use opnsense|pfsense|nftables|iptables)".into())]),
    };
    obj(vec![
        ("format", Value::String(format.into())),
        ("dry_run_only", Value::Bool(true)),
        ("lines_analyzed", Value::Number(lines as f64)),
        ("estimated_rules", Value::Number(detected_rules as f64)),
        ("warnings", Value::Array(warnings)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_and_dry_run_migration() {
        let m = render_prometheus_metrics("0.4.0-beta.1", 42, true, true, 5);
        assert!(m.contains("aegis_build_info{version=\"0.4.0-beta.1\",mode=\"on_premises\"} 1"));
        let mig = analyze_migration_source("opnsense", "<opnsense><filter><rule></rule><rule></rule></filter></opnsense>");
        assert_eq!(mig.get_u64("estimated_rules"), Some(2));
        assert_eq!(mig.get_bool("dry_run_only"), Some(true));
    }
}
