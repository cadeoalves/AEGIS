//! Restricted UNIX Domain Socket IPC protocol between unprivileged `aegis-web`
//! and privileged `aegis-fw-agent`.
//!
//! Strictly allowlists structured operations — NO arbitrary shell or command execution.

use crate::json::{self, obj, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const MAX_IPC_BYTES: usize = 128 * 1024;
pub const IPC_TIMEOUT_SECS: u64 = 10;

pub const ALLOWED_OPS: &[&str] = &[
    "ping",
    "status",
    "verify_table",
    "list_counters",
    "apply_policy",
    "confirm_commit",
    "rollback_now",
    "restore_persisted",
    "endpoint_guardian_sync",
    "endpoint_guardian_reconcile",
    "adaptive_defense_sync",
    "active_defense_sync",
    "active_defense_status",
    "service_ctl",
    "service_apply_dhcpv4",
    "service_apply_unbound",
    "service_apply_ntp",
    "egress_sync",
    "diag_capture",
    "diag_validators",
    "service_apply_radvd",
    "diag_pcap_capture",
    "asce_nft_snapshot",
    "asce_conntrack_list",
    "dns_shield_apply",
    "tunnel_guardian_apply",
    "network_apply",
    "network_iface_apply",
    "network_route_apply",
    "network_multiwan_apply",
    "network_rollback",
    "network_tx_apply",
    "network_tx_confirm",
    "network_tx_status",
    "network_vip_apply",
    "network_pbr_apply",
    "network_frr_apply",
    "apt_ctl",
    "repo_ctl",
    "vpn_apply",
    "ids_apply",
    "diag_ping",
    "lb_apply",
    "protocol_ctl",
    "update_ctl",
    "kernel_ctl",
];

pub fn validate_ipc_request(req: &Value) -> Result<String, String> {
    let op = req.get_str("op").ok_or("missing ipc op")?;
    if !ALLOWED_OPS.contains(&op) {
        return Err(format!("forbidden or unknown IPC operation '{op}'"));
    }
    Ok(op.to_string())
}

/// Send one structured JSON-line request to `aegis-fw-agent` over a UNIX Domain Socket.
pub fn call_agent(socket_path: &Path, request: &Value) -> Result<Value, String> {
    call_agent_timeout(socket_path, request, IPC_TIMEOUT_SECS)
}

pub fn call_agent_timeout(socket_path: &Path, request: &Value, timeout_secs: u64) -> Result<Value, String> {
    let payload = request.to_json_string();
    if payload.len() > MAX_IPC_BYTES {
        return Err("IPC request exceeds maximum allowed size".into());
    }
    let _ = validate_ipc_request(request)?;
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("failed to connect to fw-agent socket {}: {e}", socket_path.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(timeout_secs)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(timeout_secs)));
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("IPC write failed: {e}"))?;
    stream
        .write_all(b"\n")
        .map_err(|e| format!("IPC newline failed: {e}"))?;
    stream.flush().map_err(|e| format!("IPC flush failed: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("IPC read failed: {e}"))?;
    if n == 0 || n > MAX_IPC_BYTES {
        return Err("empty or oversized IPC response".into());
    }
    let parsed = json::parse(line.trim()).map_err(|e| format!("invalid IPC JSON: {e}"))?;
    if parsed.get_bool("ok") == Some(false) {
        let err = parsed
            .get_str("error")
            .unwrap_or("fw-agent rejected request")
            .to_string();
        return Err(err);
    }
    Ok(parsed)
}

pub fn make_ok(data: Value) -> Value {
    obj(vec![("ok", Value::Bool(true)), ("data", data)])
}


pub const APT_ALLOW_PKGS: &[&str] = &[
    "mtr-tiny", "vnstat", "lldpd", "tcpdump", "iperf3", "bind9-dnsutils",
    "wireguard-tools", "suricata", "chrony", "unbound", "dnsmasq-base", "dnsmasq",
    "radvd", "haproxy", "frr", "freeradius", "kea-dhcp4-server", "charon-systemd",
    "keepalived", "conntrackd", "traceroute", "iputils-ping",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCtlAction {
    Install,
    Rollback,
    InstallOffline,
    SetChannel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AptCtlAction {
    List,
    Simulate,
    Install,
    Remove,
    Upgrade,
    Refresh,
    Upgradable,
    Search,
    Hold,
    Unhold,
    SimulateMode,
    DownloadOnly,
    UpgradeMode,
    History,
    Inventory,
    Depends,
    Changelog,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelCtlAction {
    Info,
    VerifyBoot,
    ProtectRecovery,
    List,
    Install,
    Remove,
    ScheduleReboot,
    SetDefault,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoCtlAction {
    List,
    Toggle,
    Add,
    Test,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkgIpcRequest {
    UpdateCtl {
        action: UpdateCtlAction,
        bundle_path: Option<String>,
        dependencies: Vec<String>,
        correlation_id: String,
    },
    AptCtl {
        action: AptCtlAction,
        package: Option<String>,
        mode: Option<String>,
        query: Option<String>,
        packages: Vec<String>,
        correlation_id: String,
    },
    KernelCtl {
        action: KernelCtlAction,
        kernel_version: Option<String>,
        correlation_id: String,
    },
    RepoCtl {
        action: RepoCtlAction,
        file: Option<String>,
        enabled: Option<bool>,
        uri: Option<String>,
        suite: Option<String>,
        components: Option<String>,
        signed_by: Option<String>,
        correlation_id: String,
    },
}

pub fn is_valid_deb_pkg_name(pkg: &str) -> bool {
    !pkg.is_empty()
        && pkg.len() <= 128
        && pkg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.'))
        && pkg.as_bytes()[0].is_ascii_alphanumeric()
}

pub fn parse_pkg_ipc_request(req: &Value) -> Result<PkgIpcRequest, (&'static str, String)> {
    let cid = req.get_str("correlation_id").unwrap_or("pkg-none").to_string();
    let op = req
        .get_str("op")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(("ERR_MISSING_PARAM", "missing required 'op' parameter".to_string()))?;

    match op {
        "update_ctl" => {
            let act_s = req
                .get_str("action")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(("ERR_MISSING_PARAM", "missing required 'action' parameter for update_ctl".to_string()))?;
            let action = match act_s {
                "install" => UpdateCtlAction::Install,
                "rollback" => UpdateCtlAction::Rollback,
                "install-offline" => UpdateCtlAction::InstallOffline,
                "set-channel" => UpdateCtlAction::SetChannel,
                _ => return Err(("ERR_UNSUPPORTED_OP", format!("unsupported update_ctl action '{act_s}'"))),
            };
            let bundle_path = req
                .get_str("bundle_path")
                .or_else(|| req.get_str("channel"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if action == UpdateCtlAction::SetChannel {
                let ch = bundle_path.as_deref().unwrap_or("");
                if !crate::agp::is_valid_channel(ch) {
                    return Err(("ERR_INVALID_REQUEST", "invalid update channel".to_string()));
                }
            }
            if action == UpdateCtlAction::InstallOffline {
                let b = bundle_path.as_deref().unwrap_or("");
                if b.is_empty() || b.contains("..") || !b.starts_with("/var/lib/aegis/updates/") {
                    return Err(("ERR_INVALID_REQUEST", "invalid offline .agp bundle path".to_string()));
                }
            }
            let mut deps = Vec::new();
            if let Some(Value::Array(arr)) = req.get("dependencies") {
                for item in arr {
                    let dep = item.as_str().unwrap_or("").trim();
                    if !is_valid_deb_pkg_name(dep) {
                        return Err(("ERR_INVALID_PACKAGE", format!("invalid dependency package name '{dep}'")));
                    }
                    if !APT_ALLOW_PKGS.contains(&dep) {
                        return Err(("ERR_PKG_UNAUTHORIZED", format!("dependency '{dep}' is not in the signed APT allowlist")));
                    }
                    deps.push(dep.to_string());
                }
            }
            Ok(PkgIpcRequest::UpdateCtl { action, bundle_path, dependencies: deps, correlation_id: cid })
        }
        "apt_ctl" => {
            let act_s = req
                .get_str("action")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(("ERR_MISSING_PARAM", "missing required 'action' parameter for apt_ctl".to_string()))?;
            let action = match act_s {
                "list" => AptCtlAction::List,
                "simulate" => AptCtlAction::Simulate,
                "install" => AptCtlAction::Install,
                "remove" => AptCtlAction::Remove,
                "upgrade" => AptCtlAction::Upgrade,
                "refresh" => AptCtlAction::Refresh,
                "upgradable" => AptCtlAction::Upgradable,
                "search" => AptCtlAction::Search,
                "hold" => AptCtlAction::Hold,
                "unhold" => AptCtlAction::Unhold,
                "simulate_mode" => AptCtlAction::SimulateMode,
                "download_only" => AptCtlAction::DownloadOnly,
                "upgrade_mode" => AptCtlAction::UpgradeMode,
                "history" => AptCtlAction::History,
                "inventory" => AptCtlAction::Inventory,
                "depends" => AptCtlAction::Depends,
                "changelog" => AptCtlAction::Changelog,
                _ => return Err(("ERR_UNSUPPORTED_OP", format!("unsupported apt_ctl action '{act_s}'"))),
            };
            let pkg = req.get_str("package").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let mode = req.get_str("mode").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let query = req.get_str("query").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let mut pkgs = Vec::new();
            if let Some(Value::Array(arr)) = req.get("packages") {
                for item in arr {
                    let p = item.as_str().unwrap_or("").trim();
                    if !is_valid_deb_pkg_name(p) {
                        return Err(("ERR_INVALID_PACKAGE", format!("invalid Debian package name '{p}'")));
                    }
                    pkgs.push(p.to_string());
                }
            }
            match action {
                AptCtlAction::Simulate | AptCtlAction::Install | AptCtlAction::Remove | AptCtlAction::Upgrade | AptCtlAction::Depends | AptCtlAction::Changelog => {
                    let p = pkg.as_deref().ok_or(("ERR_MISSING_PARAM", "missing required 'package' parameter".to_string()))?;
                    if !is_valid_deb_pkg_name(p) {
                        return Err(("ERR_INVALID_PACKAGE", format!("invalid Debian package name '{p}'")));
                    }
                    if !APT_ALLOW_PKGS.contains(&p) {
                        return Err(("ERR_PKG_UNAUTHORIZED", format!("package '{p}' is not in the signed APT allowlist")));
                    }
                }
                AptCtlAction::Hold | AptCtlAction::Unhold => {
                    let p = pkg.as_deref().ok_or(("ERR_MISSING_PARAM", "missing required 'package' parameter".to_string()))?;
                    if !is_valid_deb_pkg_name(p) {
                        return Err(("ERR_INVALID_PACKAGE", format!("invalid Debian package name '{p}'")));
                    }
                }
                AptCtlAction::Search | AptCtlAction::Inventory => {
                    let q = match (action == AptCtlAction::Inventory, query.as_deref()) {
                        (_, Some(q)) => q,
                        (true, None) => "",
                        (false, None) => return Err(("ERR_MISSING_PARAM", "missing required 'query' parameter".to_string())),
                    };
                    if q.len() > 64 || !q.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.' | b'_')) {
                        return Err(("ERR_INVALID_REQUEST", "invalid package search query".to_string()));
                    }
                }
                AptCtlAction::Refresh | AptCtlAction::SimulateMode | AptCtlAction::UpgradeMode | AptCtlAction::DownloadOnly => {
                    if let Some(ref m) = mode {
                        if !matches!(m.as_str(), "standard" | "security" | "full") {
                            return Err(("ERR_INVALID_REQUEST", format!("unsupported upgrade mode '{m}'")));
                        }
                    }
                }
                AptCtlAction::List | AptCtlAction::Upgradable | AptCtlAction::History => {}
            }
            Ok(PkgIpcRequest::AptCtl { action, package: pkg, mode, query, packages: pkgs, correlation_id: cid })
        }
        "kernel_ctl" => {
            let act_s = req
                .get_str("action")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(("ERR_MISSING_PARAM", "missing required 'action' parameter for kernel_ctl".to_string()))?;
            let action = match act_s {
                "info" => KernelCtlAction::Info,
                "verify_boot" => KernelCtlAction::VerifyBoot,
                "protect_recovery" => KernelCtlAction::ProtectRecovery,
                "list" => KernelCtlAction::List,
                "install" => KernelCtlAction::Install,
                "remove" => KernelCtlAction::Remove,
                "schedule_reboot" => KernelCtlAction::ScheduleReboot,
                "set_default" => KernelCtlAction::SetDefault,
                _ => return Err(("ERR_UNSUPPORTED_OP", format!("unsupported kernel_ctl action '{act_s}'"))),
            };
            let kv = req.get_str("kernel_version").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if matches!(action, KernelCtlAction::Install | KernelCtlAction::Remove | KernelCtlAction::SetDefault) {
                let k = kv.as_deref().ok_or(("ERR_MISSING_PARAM", "missing required 'kernel_version' parameter".to_string()))?;
                if !is_valid_deb_pkg_name(k) || !k.starts_with("linux-image-") {
                    return Err(("ERR_INVALID_PACKAGE", format!("invalid kernel package name '{k}'")));
                }
            }
            Ok(PkgIpcRequest::KernelCtl { action, kernel_version: kv, correlation_id: cid })
        }
        "repo_ctl" => {
            let act_s = req
                .get_str("action")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(("ERR_MISSING_PARAM", "missing required 'action' parameter for repo_ctl".to_string()))?;
            let action = match act_s {
                "list" => RepoCtlAction::List,
                "toggle" => RepoCtlAction::Toggle,
                "add" => RepoCtlAction::Add,
                "test" => RepoCtlAction::Test,
                _ => return Err(("ERR_UNSUPPORTED_OP", format!("unsupported repo_ctl action '{act_s}'"))),
            };
            let file = req.get_str("file").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let enabled = req.get_bool("enabled");
            let uri = req.get_str("uri").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let suite = req.get_str("suite").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let components = req.get_str("components").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let signed_by = req.get_str("signed_by").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if matches!(action, RepoCtlAction::Toggle | RepoCtlAction::Test) {
                let f = file.as_deref().ok_or(("ERR_MISSING_PARAM", "missing 'file' parameter".to_string()))?;
                let basename = f.strip_prefix("/etc/apt/sources.list.d/").unwrap_or("");
                if basename.is_empty() || basename.contains("..") || !basename.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) || !(basename.ends_with(".sources") || basename.ends_with(".list")) {
                    return Err(("ERR_INVALID_REQUEST", "repo file must be inside /etc/apt/sources.list.d/".to_string()));
                }
            }
            if action == RepoCtlAction::Add {
                let u = uri.as_deref().ok_or(("ERR_MISSING_PARAM", "missing 'uri' parameter".to_string()))?;
                let bad_ssrf = u.contains("169.254.169.254") || u.contains("metadata.google") || u.contains("127.0.0.1") || u.contains("localhost");
                if !u.starts_with("https://") || bad_ssrf || u.chars().any(|c| c.is_whitespace()) {
                    return Err(("ERR_INVALID_REQUEST", "repository URI must be a valid public HTTPS URL".to_string()));
                }
                let s = suite.as_deref().ok_or(("ERR_MISSING_PARAM", "missing 'suite' parameter".to_string()))?;
                if !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/' | b'.')) {
                    return Err(("ERR_INVALID_REQUEST", "invalid suite".to_string()));
                }
                if let Some(c) = components.as_deref() {
                    if c.len() > 256 || !c.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'.')) {
                        return Err(("ERR_INVALID_REQUEST", "invalid repository components".to_string()));
                    }
                }
                let k = signed_by.as_deref().ok_or(("ERR_MISSING_PARAM", "signed-by keyring path required".to_string()))?;
                if k.contains("..") || k.chars().any(|c| c.is_whitespace() || c.is_control()) || (!k.starts_with("/etc/apt/keyrings/") && !k.starts_with("/usr/share/keyrings/")) {
                    return Err(("ERR_INVALID_REQUEST", "signed_by must reside in /etc/apt/keyrings/ or /usr/share/keyrings/".to_string()));
                }
            }
            Ok(PkgIpcRequest::RepoCtl { action, file, enabled, uri, suite, components, signed_by, correlation_id: cid })
        }
        other => Err(("ERR_UNSUPPORTED_OP", format!("unsupported package daemon op '{other}'"))),
    }
}

pub fn make_err_code(code: &str, msg: impl Into<String>) -> Value {
    obj(vec![
        ("ok", Value::Bool(false)),
        ("error_code", Value::String(code.into())),
        ("error", Value::String(msg.into())),
    ])
}

pub fn make_err(msg: impl Into<String>) -> Value {
    obj(vec![
        ("ok", Value::Bool(false)),
        ("error", Value::String(msg.into())),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_arbitrary_shell_or_unknown_ipc_ops() {
        assert!(validate_ipc_request(&obj(vec![("op", Value::String("exec_shell".into()))])).is_err());
        assert!(validate_ipc_request(&obj(vec![("op", Value::String("flush_all".into()))])).is_err());
        assert!(validate_ipc_request(&obj(vec![("op", Value::String("ping".into()))])).is_ok());
        assert!(validate_ipc_request(&obj(vec![("op", Value::String("apply_policy".into()))])).is_ok());
    }

    #[test]
    fn repo_listing_and_validation() {
        let list = crate::json::parse(r#"{"op":"repo_ctl","action":"list"}"#).unwrap();
        assert!(validate_ipc_request(&list).is_ok());
        assert!(matches!(parse_pkg_ipc_request(&list), Ok(PkgIpcRequest::RepoCtl {action: RepoCtlAction::List, ..})));
        let unsafe_path = crate::json::parse(r#"{"op":"repo_ctl","action":"toggle","file":"/etc/apt/sources.list.d/foo/bar.sources"}"#).unwrap();
        assert!(parse_pkg_ipc_request(&unsafe_path).is_err());
        let unsafe_component = crate::json::parse(r#"{"op":"repo_ctl","action":"add","uri":"https://example.org","suite":"trixie","components":"main\nTrusted: yes","signed_by":"/usr/share/keyrings/debian-archive-keyring.gpg"}"#).unwrap();
        assert!(parse_pkg_ipc_request(&unsafe_component).is_err());
    }

    #[test]
    fn enforces_separated_pkg_ipc_paths_and_rejects_empty_apt_pkg() {
        // 1. Platform update without APT package parameter succeeds
        let upd = obj(vec![("op", Value::String("update_ctl".into())), ("action", Value::String("install".into()))]);
        assert!(matches!(parse_pkg_ipc_request(&upd), Ok(PkgIpcRequest::UpdateCtl { action: UpdateCtlAction::Install, .. })));

        // 2. Platform update with explicit allowlisted dependency succeeds; unauthorized fails
        let upd_dep_ok = obj(vec![
            ("op", Value::String("update_ctl".into())),
            ("action", Value::String("install".into())),
            ("dependencies", Value::Array(vec![Value::String("tcpdump".into())])),
        ]);
        assert!(parse_pkg_ipc_request(&upd_dep_ok).is_ok());
        let upd_dep_bad = obj(vec![
            ("op", Value::String("update_ctl".into())),
            ("action", Value::String("install".into())),
            ("dependencies", Value::Array(vec![Value::String("bash".into())])),
        ]);
        assert_eq!(parse_pkg_ipc_request(&upd_dep_bad).unwrap_err().0, "ERR_PKG_UNAUTHORIZED");

        // 3. Empty APT package name rejected BEFORE allowlist
        let apt_empty = obj(vec![
            ("op", Value::String("apt_ctl".into())),
            ("action", Value::String("install".into())),
            ("package", Value::String("".into())),
        ]);
        assert_eq!(parse_pkg_ipc_request(&apt_empty).unwrap_err().0, "ERR_MISSING_PARAM");

        // 4. Unauthorized APT package rejected
        let apt_unauth = obj(vec![
            ("op", Value::String("apt_ctl".into())),
            ("action", Value::String("install".into())),
            ("package", Value::String("netcat".into())),
        ]);
        assert_eq!(parse_pkg_ipc_request(&apt_unauth).unwrap_err().0, "ERR_PKG_UNAUTHORIZED");

        // 5. Valid authorized APT package accepted
        let apt_ok = obj(vec![
            ("op", Value::String("apt_ctl".into())),
            ("action", Value::String("install".into())),
            ("package", Value::String("tcpdump".into())),
        ]);
        assert!(matches!(parse_pkg_ipc_request(&apt_ok), Ok(PkgIpcRequest::AptCtl { action: AptCtlAction::Install, .. })));

        // 6. Kernel Manager dispatch accepted
        let kern = obj(vec![
            ("op", Value::String("kernel_ctl".into())),
            ("action", Value::String("protect_recovery".into())),
        ]);
        assert!(matches!(parse_pkg_ipc_request(&kern), Ok(PkgIpcRequest::KernelCtl { action: KernelCtlAction::ProtectRecovery, .. })));

        // 7. Missing op never falls back to apt_ctl
        let no_op = obj(vec![("action", Value::String("install".into()))]);
        assert_eq!(parse_pkg_ipc_request(&no_op).unwrap_err().0, "ERR_MISSING_PARAM");
    }

    #[test]
    fn apt_inventory_accepts_empty_query_but_search_requires_query() {
        let inventory = obj(vec![
            ("op", Value::String("apt_ctl".into())),
            ("action", Value::String("inventory".into())),
            ("query", Value::String("".into())),
        ]);
        assert!(parse_pkg_ipc_request(&inventory).is_ok());
        let search = obj(vec![
            ("op", Value::String("apt_ctl".into())),
            ("action", Value::String("search".into())),
            ("query", Value::String("".into())),
        ]);
        assert!(parse_pkg_ipc_request(&search).is_err());
    }

}
