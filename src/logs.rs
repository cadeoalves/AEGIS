//! AEGIS Unified Live Log Explorer — Phase 17.6.3
//!
//! Reads bounded, redacted logs from systemd journald using a strict unit
//! allowlist and zero shell interpolation. Also integrates with admin audit logs.

use crate::auth::now_epoch;
use crate::json::{obj, parse, Value};
use std::process::Command;

pub const ALLOWED_UNITS: &[&str] = &[
    "all",
    "aegis-web",
    "aegis-fw-agent",
    "aegis-lab-dnsmasq",
    "aegis-dns-proxy",
    "nginx",
    "nftables",
    "chrony",
    "suricata",
    "unbound",
    "kea-dhcp4-server",
    "radvd",
    "haproxy",
    "aegis-update-server",
    "aegis-clusterd",
    "systemd-networkd",
];

fn redact(input: &str) -> String {
    let mut s = input.to_string();
    for key in ["password", "token", "secret", "PVEAPIToken", "Authorization", "Bearer "] {
        let lower = s.to_ascii_lowercase();
        let kl = key.to_ascii_lowercase();
        if let Some(idx) = lower.find(&kl) {
            let cut = (idx + key.len()).min(s.len());
            if key == "Bearer " {
                s = format!("{}[REDACTED]", &s[..cut]);
            } else if let Some(rest) = s.get(cut..) {
                if rest.starts_with('=') || rest.starts_with(':') || rest.starts_with(' ') {
                    s = format!("{}[REDACTED]", &s[..=cut]);
                }
            }
        }
    }
    s.chars().take(600).collect()
}

fn priority_label(p: &str) -> &'static str {
    match p {
        "0" => "EMERG",
        "1" => "ALERT",
        "2" => "CRIT",
        "3" => "ERR",
        "4" => "WARN",
        "5" => "NOTICE",
        "6" => "INFO",
        "7" => "DEBUG",
        _ => "INFO",
    }
}

pub fn query_journal(unit: &str, filter: &str, severity: &str, limit: usize) -> Value {
    let u = unit.trim();
    let safe_unit = if ALLOWED_UNITS.contains(&u) { u } else { "all" };
    let lim = limit.clamp(10, 300);
    let mut args = vec!["--no-pager".to_string(), "-o".to_string(), "json".to_string(), "-n".to_string(), lim.to_string()];
    if safe_unit != "all" {
        args.push("-u".to_string());
        args.push(safe_unit.to_string());
    }
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = Command::new("journalctl").args(&refs).output();
    let fl = filter.trim().to_ascii_lowercase();
    let sev = severity.trim().to_ascii_uppercase();
    let mut entries = Vec::new();
    let mut err_msg = String::new();

    match out {
        Ok(o) => {
            let text = String::from_utf8_lossy(&o.stdout);
            for ln in text.lines() {
                if let Ok(v) = parse(ln) {
                    let msg = redact(v.get_str("MESSAGE").unwrap_or(""));
                    let prio = priority_label(v.get_str("PRIORITY").unwrap_or("6"));
                    let svc = v.get_str("_SYSTEMD_UNIT")
                        .or_else(|| v.get_str("SYSLOG_IDENTIFIER"))
                        .unwrap_or("system")
                        .to_string();
                    let ts_us = v.get_str("__REALTIME_TIMESTAMP")
                        .and_then(|x| x.parse::<u64>().ok())
                        .unwrap_or(0);
                    if !sev.is_empty() && sev != "ALL" && prio != sev { continue; }
                    if !fl.is_empty() && !msg.to_ascii_lowercase().contains(&fl) && !svc.to_ascii_lowercase().contains(&fl) { continue; }
                    entries.push(obj(vec![
                        ("timestamp_epoch", Value::Number((ts_us / 1_000_000) as f64)),
                        ("unit", Value::String(svc)),
                        ("severity", Value::String(prio.into())),
                        ("message", Value::String(msg)),
                    ]));
                }
            }
            if entries.is_empty() && !o.status.success() {
                err_msg = String::from_utf8_lossy(&o.stderr).trim().to_string();
            }
        }
        Err(e) => err_msg = format!("journalctl unavailable: {e}"),
    }

    entries.reverse();
    let units_val: Vec<Value> = ALLOWED_UNITS.iter().map(|x| Value::String((*x).into())).collect();
    obj(vec![
        ("timestamp_epoch", Value::Number(now_epoch() as f64)),
        ("unit", Value::String(safe_unit.into())),
        ("count", Value::Number(entries.len() as f64)),
        ("available_units", Value::Array(units_val)),
        ("error", Value::String(err_msg)),
        ("entries", Value::Array(entries)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_in_log_messages() {
        let r = redact("Authorization: Bearer abc123secretvalue");
        assert!(r.contains("[REDACTED]"));
        assert!(!r.contains("abc123secretvalue"));
    }

    #[test]
    fn allowlist_rejects_arbitrary_unit() {
        let res = query_journal("nonexistent;rm -rf /", "", "ALL", 10);
        assert_eq!(res.get_str("unit"), Some("all"));
    }
}
