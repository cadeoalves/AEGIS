//! AEGIS Command Center — Typed diagnostic jobs with ZERO shell interpolation.
//! Web PTY terminal is explicitly DISABLED by default for security.
#![forbid(unsafe_code)]

use crate::json::{obj, Value};
use std::process::Command;

fn safe_target(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
}

pub fn run_typed_diagnostic(tool: &str, target: &str) -> Result<Value, String> {
    let (cmd, args): (&str, Vec<String>) = match tool {
        "interfaces" => ("ip", vec!["-br".into(), "a".into()]),
        "routes" => ("ip", vec!["route".into(), "show".into()]),
        "arp" => ("ip", vec!["neigh".into(), "show".into()]),
        "services" => ("systemctl", vec!["list-units".into(), "--type=service".into(), "--state=running".into(), "--no-pager".into(), "--no-legend".into()]),
        "disk" => ("df", vec!["-h".into(), "/".into()]),
        "memory" => ("free", vec!["-h".into()]),
        "uptime" => ("uptime", vec![]),
        "agp_info" => ("aegis-updater", vec!["protocol".into(), "info".into()]),
        "cluster_quorum" => ("aegis-cluster", vec!["quorum".into()]),
        "nft_status" => ("nft", vec!["list".into(), "tables".into()]),
        "ping" => {
            if !safe_target(target) {
                return Err("invalid ping target".into());
            }
            ("ping", vec!["-c".into(), "2".into(), "-W".into(), "2".into(), target.into()])
        }
        "dig" => {
            if !safe_target(target) {
                return Err("invalid DNS target".into());
            }
            ("dig", vec!["+short".into(), target.into()])
        }
        _ => return Err(format!("unsupported diagnostic tool '{tool}' (arbitrary shell forbidden)")),
    };
    let out = Command::new(cmd)
        .args(&args)
        .output()
        .map_err(|e| format!("tool '{cmd}' unavailable: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).chars().take(12_000).collect::<String>();
    let stderr = String::from_utf8_lossy(&out.stderr).chars().take(2_000).collect::<String>();
    Ok(obj(vec![
        ("tool", Value::String(tool.into())),
        ("target", Value::String(target.into())),
        ("exit_code", Value::Number(out.status.code().unwrap_or(-1) as f64)),
        ("stdout", Value::String(stdout)),
        ("stderr", Value::String(stderr)),
        ("shell_interpolation", Value::Bool(false)),
    ]))
}

pub fn status_json() -> Value {
    obj(vec![
        ("web_terminal_enabled", Value::Bool(false)),
        ("web_terminal_policy", Value::String("Disabled by default; requires dedicated admin VPN + MFA + individual PTY user".into())),
        ("allowed_tools", Value::Array(vec![
            "interfaces", "routes", "arp", "services", "disk", "memory", "uptime", "agp_info", "cluster_quorum", "nft_status", "ping", "dig",
        ].into_iter().map(|s| Value::String(s.into())).collect())),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_arbitrary_shell_and_injection() {
        assert!(run_typed_diagnostic("bash", "-c id").is_err());
        assert!(run_typed_diagnostic("ping", "127.0.0.1; id").is_err());
        assert_eq!(status_json().get_bool("web_terminal_enabled"), Some(false));
    }
}
