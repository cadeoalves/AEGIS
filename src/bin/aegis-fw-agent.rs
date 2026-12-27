//! `aegis-fw-agent` — Privileged UNIX Domain Socket firewall daemon.
//! Accepts ONLY allowlisted structured operations from `aegis-web` and applies
//! validated nftables policies atomically with rollback and audit logging.
#![forbid(unsafe_code)]

use aegis::{
    audit::AuditLog,
    firewall::{FirewallEngine, DEFAULT_CONFIRM_SECS},
    ipc::{make_err, make_ok, validate_ipc_request, MAX_IPC_BYTES},
    json::{self, obj, Value},
    policy::FirewallPolicy,
};
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

struct AgentState {
    engine: FirewallEngine,
    audit: AuditLog,
    apply_enabled: bool,
}

fn parse_counters(raw_nft: &str) -> Value {
    let mut rules = Vec::new();
    let mut total_packets: u64 = 0;
    let mut total_bytes: u64 = 0;
    for line in raw_nft.lines() {
        let t = line.trim();
        if let Some(pos) = t.find("counter packets ") {
            let rest = &t[pos + "counter packets ".len()..];
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if toks.len() >= 3 && toks[1] == "bytes" {
                let pkts = toks[0].parse::<u64>().unwrap_or(0);
                let bytes = toks[2].parse::<u64>().unwrap_or(0);
                total_packets = total_packets.saturating_add(pkts);
                total_bytes = total_bytes.saturating_add(bytes);
                rules.push(obj(vec![
                    ("rule", Value::String(t.into())),
                    ("packets", Value::Number(pkts as f64)),
                    ("bytes", Value::Number(bytes as f64)),
                ]));
            }
        }
    }
    obj(vec![
        ("total_packets", Value::Number(total_packets as f64)),
        ("total_bytes", Value::Number(total_bytes as f64)),
        ("rules", Value::Array(rules)),
    ])
}


fn apply_service_file_transactional(
    target: &std::path::Path,
    backup_dir: &std::path::Path,
    backup_path: &std::path::Path,
    content: &[u8],
    unit: &str,
    should_run: bool,
) -> Result<Value, String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {} failed: {e}", parent.display()))?;
    }
    fs::create_dir_all(backup_dir).map_err(|e| format!("mkdir backup failed: {e}"))?;

    let had_prev = target.exists();
    if had_prev {
        let _ = fs::copy(target, backup_path);
    }

    let tmp_name = format!("{}.tmp.{}", target.file_name().and_then(|n| n.to_str()).unwrap_or("cfg"), std::process::id());
    let tmp_path = target.with_file_name(tmp_name);
    match fs::write(&tmp_path, content) {
        Ok(()) => {
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644));
            fs::rename(&tmp_path, target).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!("atomic rename failed: {e}")
            })?;
        }
        Err(e) if e.raw_os_error() == Some(30) => {
            fs::write(target, content).map_err(|e2| format!("direct write failed: {e2}"))?;
            let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o644));
        }
        Err(e) => return Err(format!("stage write failed: {e}")),
    }

    if should_run {
        let out = std::process::Command::new("systemctl").args(["restart", unit]).output();
        match out {
            Ok(o) if o.status.success() => {
                let st = std::process::Command::new("systemctl").args(["is-active", unit]).output()
                    .map(|a| String::from_utf8_lossy(&a.stdout).trim().to_string())
                    .unwrap_or_else(|_| "unknown".into());
                if st == "active" {
                    Ok(obj(vec![
                        ("status", Value::String("applied_and_running".into())),
                        ("unit", Value::String(unit.into())),
                        ("target", Value::String(target.display().to_string())),
                        ("state", Value::String(st)),
                        ("rolled_back", Value::Bool(false)),
                    ]))
                } else {
                    if had_prev { let _ = fs::copy(backup_path, target); } else { let _ = fs::remove_file(target); }
                    let _ = std::process::Command::new("systemctl").args(["restart", unit]).output();
                    Err(format!("service {unit} did not reach active state (got '{st}'); rolled back"))
                }
            }
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if had_prev { let _ = fs::copy(backup_path, target); } else { let _ = fs::remove_file(target); }
                let _ = std::process::Command::new("systemctl").args(["restart", unit]).output();
                Err(format!("systemctl restart {unit} failed ({err}); rolled back previous config"))
            }
            Err(e) => {
                if had_prev { let _ = fs::copy(backup_path, target); } else { let _ = fs::remove_file(target); }
                Err(format!("systemctl spawn failed ({e}); rolled back previous config"))
            }
        }
    } else {
        Ok(obj(vec![
            ("status", Value::String("staged_disabled".into())),
            ("unit", Value::String(unit.into())),
            ("target", Value::String(target.display().to_string())),
            ("state", Value::String("disabled".into())),
            ("rolled_back", Value::Bool(false)),
        ]))
    }
}

fn handle_client(mut stream: UnixStream, state: Arc<Mutex<AgentState>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut line = String::new();
    let n = match reader.read_line(&mut line) {
        Ok(n) => n,
        Err(_) => return,
    };
    if n == 0 || n > MAX_IPC_BYTES {
        let _ = writeln!(stream, "{}", make_err("invalid IPC message size").to_json_string());
        return;
    }

    let req = match json::parse(line.trim()) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(stream, "{}", make_err(format!("invalid JSON: {e}")).to_json_string());
            return;
        }
    };

    let op = match validate_ipc_request(&req) {
        Ok(o) => o,
        Err(e) => {
            if let Ok(st) = state.lock() {
                st.audit
                    .record("ipc", "aegis-web", "ipc", "rejected_op", "fw-agent", "denied", &e);
            }
            let _ = writeln!(stream, "{}", make_err(e).to_json_string());
            return;
        }
    };

    let cid = req.get_str("correlation_id").unwrap_or("ipc");
    let resp = {
        let Ok(st) = state.lock() else {
            return;
        };
        match op.as_str() {
            "ping" => make_ok(obj(vec![
                ("agent", Value::String("aegis-fw-agent".into())),
                ("table", Value::String(st.engine.table_name.clone())),
                ("apply_enabled", Value::Bool(st.apply_enabled)),
            ])),
            "status" => {
                let _ = st.engine.rollback_if_expired();
                let loaded = st.engine.verify_kernel_table().is_ok();
                make_ok(obj(vec![
                    ("table", Value::String(st.engine.table_name.clone())),
                    ("table_loaded", Value::Bool(loaded)),
                    ("apply_enabled", Value::Bool(st.apply_enabled)),
                    (
                        "pending",
                        st.engine.pending_status().unwrap_or(Value::Null),
                    ),
                ]))
            }
            "verify_table" => match st.engine.verify_kernel_table() {
                Ok(raw) => make_ok(obj(vec![("table_text", Value::String(raw))])),
                Err(e) => make_err(e.to_string()),
            },
            "list_counters" => match st.engine.verify_kernel_table() {
                Ok(raw) => make_ok(parse_counters(&raw)),
                Err(_) => make_ok(obj(vec![
                    ("total_packets", Value::Number(0.0)),
                    ("total_bytes", Value::Number(0.0)),
                    ("rules", Value::Array(Vec::new())),
                ])),
            },
            "apply_policy" => {
                if !st.apply_enabled {
                    make_err("kernel nftables apply disabled on fw-agent")
                } else if let Some(pval) = req.get("policy") {
                    match FirewallPolicy::from_json(pval) {
                        Ok(policy) => {
                            let confirm_secs = req
                                .get_u64("confirm_secs")
                                .unwrap_or(DEFAULT_CONFIRM_SECS)
                                .clamp(5, 180);
                            match st.engine.apply_with_rollback(&policy, confirm_secs) {
                                Ok(pending) => {
                                    st.audit.record(
                                        cid,
                                        "aegis-web",
                                        "ipc",
                                        "apply_policy",
                                        &st.engine.table_name,
                                        "pending_confirm",
                                        "applied via IPC",
                                    );
                                    make_ok(obj(vec![
                                        ("confirm_token", Value::String(pending.token)),
                                        (
                                            "deadline_epoch",
                                            Value::Number(pending.deadline_epoch as f64),
                                        ),
                                        ("confirm_secs", Value::Number(confirm_secs as f64)),
                                    ]))
                                }
                                Err(e) => {
                                    st.audit.record(
                                        cid,
                                        "aegis-web",
                                        "ipc",
                                        "apply_policy",
                                        &st.engine.table_name,
                                        "error",
                                        &e,
                                    );
                                    make_err(e)
                                }
                            }
                        }
                        Err(e) => make_err(format!("invalid policy payload: {e}")),
                    }
                } else {
                    make_err("missing policy object")
                }
            }
            "confirm_commit" => {
                let tok = req.get_str("confirm_token").unwrap_or("");
                match st.engine.confirm(tok) {
                    Ok(()) => {
                        st.audit.record(
                            cid,
                            "aegis-web",
                            "ipc",
                            "confirm_commit",
                            &st.engine.table_name,
                            "ok",
                            "commit confirmed via IPC",
                        );
                        make_ok(obj(vec![("confirmed", Value::Bool(true))]))
                    }
                    Err(e) => make_err(e),
                }
            }
            "rollback_now" => {
                if !st.apply_enabled {
                    make_err("kernel nftables apply disabled on fw-agent")
                } else {
                    match st.engine.rollback_now() {
                        Ok(()) => {
                            st.audit.record(
                                cid,
                                "aegis-web",
                                "ipc",
                                "rollback_now",
                                &st.engine.table_name,
                                "ok",
                                "rolled back via IPC",
                            );
                            make_ok(obj(vec![("rolled_back", Value::Bool(true))]))
                        }
                        Err(e) => make_err(e),
                    }
                }
            }
            "restore_persisted" => {
                if !st.apply_enabled {
                    make_err("kernel nftables apply disabled on fw-agent")
                } else {
                    match st.engine.restore_persisted() {
                        Ok(()) => make_ok(obj(vec![("restored", Value::Bool(true))])),
                        Err(e) => make_err(e),
                    }
                }
            }
            "adaptive_defense_sync" => {
                let p = aegis::adaptive_defense::default_adaptive_path();
                let mut ad = aegis::adaptive_defense::AdaptiveDefenseState::load_from(&p);
                let ruleset = match ad.sync_nft() {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = ad.save_to(&p);
                        let _ = writeln!(stream, "{}", make_err(e).to_json_string());
                        return;
                    }
                };
                if let Err(e) = ad.save_to(&p) {
                    let _ = writeln!(stream, "{}", make_err(e).to_json_string());
                    return;
                }
                st.audit.record(cid, "aegis-web", "ipc", "adaptive_defense_sync", "inet aegis_adaptive_defense", "ok", &ad.enforcement_state);
                let mut out = ad.to_json();
                if let Value::Object(ref mut m) = out {
                    m.insert("nft_ruleset".into(), Value::String(ruleset));
                }
                make_ok(out)
            }
            "endpoint_guardian_sync" => {
                let p = aegis::endpoint_guardian::default_endpoint_guardian_path();
                let mut eg = aegis::endpoint_guardian::EndpointGuardianState::load_from(&p);
                let ruleset = match eg.sync_nft() {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = eg.save_to(&p);
                        let _ = writeln!(stream, "{}", make_err(e).to_json_string());
                        return;
                    }
                };
                if let Err(e) = eg.save_to(&p) {
                    let _ = writeln!(stream, "{}", make_err(e).to_json_string());
                    return;
                }
                st.audit.record(cid, "aegis-web", "ipc", "endpoint_guardian_sync", "inet aegis_endpoint_guardian", "ok", &eg.nft_last_status);
                let mut out = eg.to_json();
                if let Value::Object(ref mut m) = out {
                    m.insert("nft_ruleset".into(), Value::String(ruleset));
                }
                make_ok(out)
            }
            "endpoint_guardian_reconcile" => {
                let p = aegis::endpoint_guardian::default_endpoint_guardian_path();
                let mut eg = aegis::endpoint_guardian::EndpointGuardianState::load_from(&p);
                let obs4 = std::process::Command::new("nft")
                    .args(["list", "set", "inet", "aegis_endpoint_guardian", "quarantined_v4"])
                    .output()
                    .map(|o| aegis::endpoint_guardian::parse_nft_set_ips(&String::from_utf8_lossy(&o.stdout)))
                    .unwrap_or_default();
                let obs6 = std::process::Command::new("nft")
                    .args(["list", "set", "inet", "aegis_endpoint_guardian", "quarantined_v6"])
                    .output()
                    .map(|o| aegis::endpoint_guardian::parse_nft_set_ips(&String::from_utf8_lossy(&o.stdout)))
                    .unwrap_or_default();
                eg.reconcile_observed(&obs4, &obs6);
                if let Err(e) = eg.save_to(&p) {
                    let _ = writeln!(stream, "{}", make_err(e).to_json_string());
                    return;
                }
                make_ok(eg.to_json())
            }
            "active_defense_status" => {
                let st_ad = aegis::active_defense::ActiveDefenseState::load_from(
                    std::path::Path::new(aegis::active_defense::DEFAULT_STATE_PATH)
                );
                let now = aegis::auth::now_epoch();
                let (v4, v6) = st_ad.active_v4_v6(now);
                let nft_loaded = std::process::Command::new("nft")
                    .args(["list", "table", "inet", "aegis_active_defense"])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                make_ok(obj(vec![
                    ("nft_loaded", Value::Bool(nft_loaded)),
                    ("active_v4", Value::Number(v4.len() as f64)),
                    ("active_v6", Value::Number(v6.len() as f64)),
                    ("apply_enabled", Value::Bool(st.apply_enabled)),
                ]))
            }
            "active_defense_sync" => {
                let ad_path = std::path::Path::new(aegis::active_defense::DEFAULT_STATE_PATH);
                let mut st_ad = aegis::active_defense::ActiveDefenseState::load_from(ad_path);
                let now = aegis::auth::now_epoch();
                let (v4, v6) = st_ad.active_v4_v6(now);
                let ruleset = match aegis::active_defense::render_nft_ruleset(&v4, &v6) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = writeln!(stream, "{}", make_err(e).to_json_string());
                        return;
                    }
                };
                if !st.apply_enabled {
                    st_ad.nft_last_status = "dry_run_apply_disabled".into();
                    let _ = st_ad.save_to(ad_path);
                    make_ok(obj(vec![
                        ("synced", Value::Bool(false)),
                        ("mode", Value::String("dry_run".into())),
                        ("v4_count", Value::Number(v4.len() as f64)),
                        ("v6_count", Value::Number(v6.len() as f64)),
                    ]))
                } else {
                    use std::process::Stdio;
                    let apply_res = (|| -> Result<(), String> {
                        let mut chk = std::process::Command::new("nft")
                            .args(["-c", "-f", "-"])
                            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
                            .spawn().map_err(|e| format!("nft unavailable: {e}"))?;
                        if let Some(mut sin) = chk.stdin.take() {
                            sin.write_all(ruleset.as_bytes()).map_err(|e| e.to_string())?;
                        }
                        let co = chk.wait_with_output().map_err(|e| e.to_string())?;
                        if !co.status.success() {
                            return Err(format!("nft check failed: {}", String::from_utf8_lossy(&co.stderr).trim()));
                        }
                        let mut app = std::process::Command::new("nft")
                            .args(["-f", "-"])
                            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
                            .spawn().map_err(|e| format!("nft apply spawn failed: {e}"))?;
                        if let Some(mut sin) = app.stdin.take() {
                            sin.write_all(ruleset.as_bytes()).map_err(|e| e.to_string())?;
                        }
                        let ao = app.wait_with_output().map_err(|e| e.to_string())?;
                        if !ao.status.success() {
                            return Err(format!("nft apply failed: {}", String::from_utf8_lossy(&ao.stderr).trim()));
                        }
                        Ok(())
                    })();
                    match apply_res {
                        Ok(()) => {
                            st_ad.nft_synced_at = Some(now);
                            st_ad.nft_last_status = "synced".into();
                            let _ = st_ad.save_to(ad_path);
                            st.audit.record(cid, "aegis-web", "ipc", "active_defense_sync", "inet aegis_active_defense", "ok", &format!("v4={} v6={}", v4.len(), v6.len()));
                            make_ok(obj(vec![
                                ("synced", Value::Bool(true)),
                                ("v4_count", Value::Number(v4.len() as f64)),
                                ("v6_count", Value::Number(v6.len() as f64)),
                            ]))
                        }
                        Err(e) => {
                            st_ad.nft_last_status = format!("error: {e}");
                            let _ = st_ad.save_to(ad_path);
                            st.audit.record(cid, "aegis-web", "ipc", "active_defense_sync", "inet aegis_active_defense", "error", &e);
                            make_err(e)
                        }
                    }
                }
            }

            "service_ctl" => {
                let unit = req.get_str("unit").unwrap_or("").trim();
                let action = req.get_str("action").unwrap_or("").trim();
                const ALLOWED_UNITS: &[&str] = &[
                    "dnsmasq", "unbound", "chrony", "aegis-dns-proxy",
                    "aegis-update-server", "aegis-clusterd", "nginx",
                    "suricata", "haproxy", "frr", "freeradius",
                ];
                const ALLOWED_ACTIONS: &[&str] = &["status", "start", "stop", "restart", "reload", "enable", "disable"];
                // Never allow stopping/disabling critical control-plane units via generic endpoint
                if !ALLOWED_UNITS.contains(&unit) {
                    st.audit.record(cid, "aegis-web", "ipc", "service_ctl", unit, "denied", "unit not allowlisted");
                    make_err(format!("unit '{unit}' is not in the privileged service allowlist"))
                } else if !ALLOWED_ACTIONS.contains(&action) {
                    st.audit.record(cid, "aegis-web", "ipc", "service_ctl", unit, "denied", "action not allowlisted");
                    make_err(format!("action '{action}' is not allowed"))
                } else if action == "status" {
                    let out = std::process::Command::new("systemctl")
                        .args(["is-active", unit])
                        .output();
                    let state_str = match out {
                        Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
                        Err(e) => format!("error: {e}"),
                    };
                    let en_out = std::process::Command::new("systemctl")
                        .args(["is-enabled", unit])
                        .output();
                    let en_str = match en_out {
                        Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
                        Err(_) => "unknown".into(),
                    };
                    make_ok(obj(vec![
                        ("unit", Value::String(unit.into())),
                        ("action", Value::String("status".into())),
                        ("state", Value::String(if state_str.is_empty() { "inactive".into() } else { state_str })),
                        ("enabled", Value::String(en_str)),
                    ]))
                } else if unit == "nginx" && matches!(action, "stop" | "disable") {
                    make_err("refusing to stop or disable nginx (Web Admin management plane protection)")
                } else {
                    let out = std::process::Command::new("systemctl")
                        .args([action, unit])
                        .output();
                    match out {
                        Ok(o) if o.status.success() => {
                            let is_active = std::process::Command::new("systemctl")
                                .args(["is-active", unit])
                                .output()
                                .map(|a| String::from_utf8_lossy(&a.stdout).trim().to_string())
                                .unwrap_or_else(|_| "unknown".into());
                            st.audit.record(cid, "aegis-web", "ipc", "service_ctl", unit, "ok", &format!("action={action} state={is_active}"));
                            make_ok(obj(vec![
                                ("unit", Value::String(unit.into())),
                                ("action", Value::String(action.into())),
                                ("state", Value::String(is_active)),
                                ("ok", Value::Bool(true)),
                            ]))
                        }
                        Ok(o) => {
                            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                            st.audit.record(cid, "aegis-web", "ipc", "service_ctl", unit, "error", &format!("action={action} err={err}"));
                            make_err(format!("systemctl {action} {unit} failed: {err}"))
                        }
                        Err(e) => {
                            st.audit.record(cid, "aegis-web", "ipc", "service_ctl", unit, "error", &e.to_string());
                            make_err(format!("systemctl spawn failed: {e}"))
                        }
                    }
                }
            }
            "service_apply_dhcpv4" => {
                let cfg = aegis::services::load_dhcpv4();
                let rendered = aegis::services::render_dnsmasq_dhcp(&cfg);
                let val = aegis::services::validate_dnsmasq_cfg(&rendered);
                let valid = val.get_bool("valid").unwrap_or(false);
                if !valid {
                    let msg = val.get_str("message").unwrap_or("dnsmasq validation failed").to_string();
                    st.audit.record(cid, "aegis-web", "ipc", "service_apply_dhcpv4", "dnsmasq", "rejected", &msg);
                    make_err(format!("dnsmasq validation failed: {msg}"))
                } else {
                    let use_lab = std::path::Path::new("/etc/systemd/system/aegis-lab-dnsmasq.service").exists();
                    let target = if use_lab {
                        std::path::Path::new("/etc/dnsmasq.d/aegis-lab-lan.conf")
                    } else {
                        std::path::Path::new("/etc/dnsmasq.d/aegis-dhcpv4.conf")
                    };
                    let unit = if use_lab { "aegis-lab-dnsmasq" } else { "dnsmasq" };
                    let backup_dir = std::path::Path::new("/var/lib/aegis/backups");
                    let backup_path = backup_dir.join(if use_lab { "aegis-lab-lan.conf.prev" } else { "aegis-dhcpv4.conf.prev" });
                    let res = apply_service_file_transactional(target, backup_dir, &backup_path, rendered.as_bytes(), unit, cfg.get_bool("enabled").unwrap_or(false));
                    match res {
                        Ok(info) => {
                            st.audit.record(cid, "aegis-web", "ipc", "service_apply_dhcpv4", "dnsmasq", "ok", info.get_str("status").unwrap_or("applied"));
                            make_ok(info)
                        }
                        Err(e) => {
                            st.audit.record(cid, "aegis-web", "ipc", "service_apply_dhcpv4", "dnsmasq", "rollback", &e);
                            make_err(e)
                        }
                    }
                }
            }
            "service_apply_unbound" => {
                let cfg = aegis::services::load_unbound();
                let rendered = aegis::services::render_unbound_conf(&cfg);
                let val = aegis::services::validate_unbound_cfg(&rendered);
                let valid = val.get_bool("valid").unwrap_or(false);
                if !valid {
                    let msg = val.get_str("message").unwrap_or("unbound validation failed").to_string();
                    st.audit.record(cid, "aegis-web", "ipc", "service_apply_unbound", "unbound", "rejected", &msg);
                    make_err(format!("unbound validation failed: {msg}"))
                } else {
                    let target = std::path::Path::new("/etc/unbound/unbound.conf.d/aegis.conf");
                    let backup_dir = std::path::Path::new("/var/lib/aegis/backups");
                    let backup_path = backup_dir.join("unbound-aegis.conf.prev");
                    let res = apply_service_file_transactional(target, backup_dir, &backup_path, rendered.as_bytes(), "unbound", cfg.get_bool("enabled").unwrap_or(true));
                    match res {
                        Ok(info) => {
                            st.audit.record(cid, "aegis-web", "ipc", "service_apply_unbound", "unbound", "ok", info.get_str("status").unwrap_or("applied"));
                            make_ok(info)
                        }
                        Err(e) => {
                            st.audit.record(cid, "aegis-web", "ipc", "service_apply_unbound", "unbound", "rollback", &e);
                            make_err(e)
                        }
                    }
                }
            }
            "service_apply_ntp" => {
                let cfg = aegis::services::load_ntp();
                let rendered = aegis::services::render_chrony_conf(&cfg);
                let target = std::path::Path::new("/etc/chrony/conf.d/aegis.conf");
                let backup_dir = std::path::Path::new("/var/lib/aegis/backups");
                let backup_path = backup_dir.join("chrony-aegis.conf.prev");
                let res = apply_service_file_transactional(target, backup_dir, &backup_path, rendered.as_bytes(), "chrony", cfg.get_bool("enabled").unwrap_or(true));
                match res {
                    Ok(info) => {
                        st.audit.record(cid, "aegis-web", "ipc", "service_apply_ntp", "chrony", "ok", info.get_str("status").unwrap_or("applied"));
                        make_ok(info)
                    }
                    Err(e) => {
                        st.audit.record(cid, "aegis-web", "ipc", "service_apply_ntp", "chrony", "rollback", &e);
                        make_err(e)
                    }
                }
            }
            "egress_sync" => {
                let omni_path = std::path::Path::new(aegis::omnidefense::DEFAULT_OMNI_PATH);
                let st_omni = aegis::omnidefense::OmniDefenseState::load_from(omni_path);
                let ruleset = match st_omni.render_egress_nft() {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = writeln!(stream, "{}", make_err(e).to_json_string());
                        return;
                    }
                };
                if !st.apply_enabled {
                    make_ok(obj(vec![
                        ("synced", Value::Bool(false)),
                        ("mode", Value::String("dry_run".into())),
                        ("table", Value::String("inet aegis_egress".into())),
                        ("egress_blocks", Value::Number(st_omni.egress_blocks.len() as f64)),
                        ("quarantined", Value::Number(st_omni.quarantined_devices.len() as f64)),
                    ]))
                } else {
                    use std::process::Stdio;
                    let apply_res = (|| -> Result<(), String> {
                        let mut chk = std::process::Command::new("nft")
                            .args(["-c", "-f", "-"])
                            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
                            .spawn().map_err(|e| format!("nft unavailable: {e}"))?;
                        if let Some(mut sin) = chk.stdin.take() {
                            sin.write_all(ruleset.as_bytes()).map_err(|e| e.to_string())?;
                        }
                        let co = chk.wait_with_output().map_err(|e| e.to_string())?;
                        if !co.status.success() {
                            return Err(format!("nft check failed: {}", String::from_utf8_lossy(&co.stderr).trim()));
                        }
                        let mut app = std::process::Command::new("nft")
                            .args(["-f", "-"])
                            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
                            .spawn().map_err(|e| format!("nft apply spawn failed: {e}"))?;
                        if let Some(mut sin) = app.stdin.take() {
                            sin.write_all(ruleset.as_bytes()).map_err(|e| e.to_string())?;
                        }
                        let ao = app.wait_with_output().map_err(|e| e.to_string())?;
                        if !ao.status.success() {
                            return Err(format!("nft apply failed: {}", String::from_utf8_lossy(&ao.stderr).trim()));
                        }
                        Ok(())
                    })();
                    match apply_res {
                        Ok(()) => {
                            st.audit.record(cid, "aegis-web", "ipc", "egress_sync", "inet aegis_egress", "ok", &format!("blocks={} quar={}", st_omni.egress_blocks.len(), st_omni.quarantined_devices.len()));
                            make_ok(obj(vec![
                                ("synced", Value::Bool(true)),
                                ("table", Value::String("inet aegis_egress".into())),
                                ("egress_blocks", Value::Number(st_omni.egress_blocks.len() as f64)),
                                ("quarantined", Value::Number(st_omni.quarantined_devices.len() as f64)),
                            ]))
                        }
                        Err(e) => {
                            st.audit.record(cid, "aegis-web", "ipc", "egress_sync", "inet aegis_egress", "error", &e);
                            make_err(e)
                        }
                    }
                }
            }


            "diag_capture" => {
                let iface = req.get_str("interface").unwrap_or("lo");
                let count = req.get_u64("count").unwrap_or(10) as u32;
                let proto = req.get_str("proto");
                let port = req.get_u64("port").map(|p| p as u16);
                match aegis::diagnostics::run_bounded_capture(iface, count, proto, port) {
                    Ok(r) => {
                        st.audit.record(cid, "aegis-web", "ipc", "diag_capture", iface, "ok", &format!("count={count}"));
                        make_ok(r)
                    }
                    Err(e) => {
                        st.audit.record(cid, "aegis-web", "ipc", "diag_capture", iface, "denied", &e);
                        make_err(e)
                    }
                }
            }
            "diag_validators" => {
                make_ok(aegis::diagnostics::run_native_validators())
            }


            "service_apply_radvd" => {
                let cfg = aegis::services::load_dhcpv6_ra();
                let rendered = aegis::services::render_radvd_conf(&cfg);
                let target = std::path::Path::new("/etc/radvd.conf");
                let backup_dir = std::path::Path::new("/var/lib/aegis/backups");
                let backup_path = backup_dir.join("radvd.conf.prev");
                let should_run = cfg.get_str("ra_mode").unwrap_or("disabled") != "disabled"
                    && cfg.get_str("interface").unwrap_or("ens18") != "ens18";
                let res = apply_service_file_transactional(target, backup_dir, &backup_path, rendered.as_bytes(), "radvd", should_run);
                match res {
                    Ok(info) => {
                        st.audit.record(cid, "aegis-web", "ipc", "service_apply_radvd", "radvd", "ok", info.get_str("status").unwrap_or("applied"));
                        make_ok(info)
                    }
                    Err(e) => {
                        st.audit.record(cid, "aegis-web", "ipc", "service_apply_radvd", "radvd", "rollback", &e);
                        make_err(e)
                    }
                }
            }
            "dns_shield_apply" => {
                let cfg = aegis::dns_shield::load_config();
                let rendered = aegis::dns_shield::render_dnsmasq_shield_conf(&cfg);
                let val = aegis::services::validate_dnsmasq_cfg(&rendered);
                if !val.get_bool("valid").unwrap_or(false) {
                    let msg = val.get_str("message").unwrap_or("dnsmasq validation failed").to_string();
                    st.audit.record(cid, "aegis-web", "ipc", "dns_shield_apply", "dnsmasq", "rejected", &msg);
                    make_err(format!("dnsmasq validation failed: {msg}"))
                } else {
                    let target = std::path::Path::new(aegis::dns_shield::DNSMASQ_SHIELD_CONF);
                    let backup_dir = std::path::Path::new("/var/lib/aegis/backups");
                    let backup_path = backup_dir.join("aegis-dns-shield.conf.prev");
                    let unit = if std::path::Path::new("/etc/systemd/system/aegis-lab-dnsmasq.service").exists() {
                        "aegis-lab-dnsmasq"
                    } else { "dnsmasq" };
                    match apply_service_file_transactional(target, backup_dir, &backup_path, rendered.as_bytes(), unit, true) {
                        Ok(info) => {
                            st.audit.record(cid, "aegis-web", "ipc", "dns_shield_apply", unit, "ok", info.get_str("status").unwrap_or("applied"));
                            make_ok(info)
                        }
                        Err(e) => {
                            st.audit.record(cid, "aegis-web", "ipc", "dns_shield_apply", unit, "rollback", &e);
                            make_err(e)
                        }
                    }
                }
            }
            "tunnel_guardian_apply" => {
                let cfg = aegis::tunnel_guardian::load_config();
                let dhcp_if = {
                    let dcfg = aegis::services::load_dhcpv4();
                    if dcfg.get_bool("enabled").unwrap_or(false) {
                        dcfg.get_str("interface").map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
                    } else {
                        None
                    }
                }
                .or_else(|| {
                        std::fs::read_dir("/etc/dnsmasq.d").ok().and_then(|rd| {
                            for entry in rd.flatten() {
                                let p = entry.path();
                                if p.extension().and_then(|e| e.to_str()) == Some("conf") {
                                    if let Ok(s) = std::fs::read_to_string(&p) {
                                        if let Some(iface) = s.lines().find_map(|ln| {
                                            ln.trim().strip_prefix("interface=").map(|x| x.trim().to_string())
                                        }) {
                                            if !iface.is_empty() { return Some(iface); }
                                        }
                                    }
                                }
                            }
                            None
                        })
                    })
                    .unwrap_or_default();
                let rendered = aegis::tunnel_guardian::render_nft_ruleset(&cfg, &dhcp_if);
                let dir = std::path::Path::new("/var/lib/aegis/tunnel_guardian");
                let fpath = dir.join("active.nft");
                let tmp_path = dir.join("active.nft.tmp");
                if let Err(e) = std::fs::create_dir_all(dir) {
                    st.audit.record(cid, "aegis-web", "ipc", "tunnel_guardian_apply", "nftables", "error", &format!("mkdir failed: {e}"));
                    make_err(format!("tunnel_guardian mkdir failed: {e}"))
                } else if !rendered.contains("table inet aegis_tunnel_guard") {
                    if let Err(e) = std::fs::write(&tmp_path, rendered.as_bytes()).and_then(|_| std::fs::rename(&tmp_path, &fpath)) {
                        st.audit.record(cid, "aegis-web", "ipc", "tunnel_guardian_apply", "nftables", "error", &format!("write failed: {e}"));
                        make_err(format!("tunnel_guardian write failed: {e}"))
                    } else {
                        let _ = std::process::Command::new("nft").args(["delete", "table", "inet", "aegis_tunnel_guard"]).output();
                        st.audit.record(cid, "aegis-web", "ipc", "tunnel_guardian_apply", "nftables", "ok", "monitor/disabled");
                        make_ok(obj(vec![
                            ("status", Value::String("monitor_mode".into())),
                            ("table", Value::String("aegis_tunnel_guard".into())),
                            ("lan_interface", Value::String(dhcp_if)),
                        ]))
                    }
                } else if let Err(e) = std::fs::write(&tmp_path, rendered.as_bytes()) {
                    st.audit.record(cid, "aegis-web", "ipc", "tunnel_guardian_apply", "nftables", "error", &format!("stage write failed: {e}"));
                    make_err(format!("tunnel_guardian stage write failed: {e}"))
                } else {
                    // Fail-closed: validate staging file BEFORE touching the live table.
                    let chk = std::process::Command::new("nft").args(["-c", "-f", &tmp_path.display().to_string()]).output();
                    match chk {
                        Ok(o) if o.status.success() => {
                            if let Err(e) = std::fs::rename(&tmp_path, &fpath) {
                                st.audit.record(cid, "aegis-web", "ipc", "tunnel_guardian_apply", "nftables", "error", &format!("rename failed: {e}"));
                                make_err(format!("tunnel_guardian commit write failed: {e}"))
                            } else {
                                let _ = std::process::Command::new("nft").args(["delete", "table", "inet", "aegis_tunnel_guard"]).output();
                                let ap = std::process::Command::new("nft").args(["-f", &fpath.display().to_string()]).output();
                                match ap {
                                    Ok(ao) if ao.status.success() => {
                                        // Independent kernel verification.
                                        let ver = std::process::Command::new("nft").args(["list", "table", "inet", "aegis_tunnel_guard"]).output();
                                        match ver {
                                            Ok(vo) if vo.status.success() => {
                                                st.audit.record(cid, "aegis-web", "ipc", "tunnel_guardian_apply", "nftables", "ok", "applied and verified aegis_tunnel_guard");
                                                make_ok(obj(vec![
                                                    ("status", Value::String("applied".into())),
                                                    ("table", Value::String("aegis_tunnel_guard".into())),
                                                    ("verified", Value::Bool(true)),
                                                    ("lan_interface", Value::String(dhcp_if)),
                                                ]))
                                            }
                                            Ok(vo) => {
                                                let em = format!("nft verification failed: {}", String::from_utf8_lossy(&vo.stderr).trim());
                                                st.audit.record(cid, "aegis-web", "ipc", "tunnel_guardian_apply", "nftables", "error", &em);
                                                make_err(em)
                                            }
                                            Err(e) => make_err(format!("nft verify spawn failed: {e}")),
                                        }
                                    }
                                    Ok(ao) => {
                                        let em = format!("nft apply failed: {}", String::from_utf8_lossy(&ao.stderr).trim());
                                        st.audit.record(cid, "aegis-web", "ipc", "tunnel_guardian_apply", "nftables", "error", &em);
                                        make_err(em)
                                    }
                                    Err(e) => make_err(format!("nft spawn failed: {e}")),
                                }
                            }
                        }
                        Ok(o) => {
                            let _ = std::fs::remove_file(&tmp_path);
                            let em = format!("nft syntax failed: {}", String::from_utf8_lossy(&o.stderr).trim());
                            st.audit.record(cid, "aegis-web", "ipc", "tunnel_guardian_apply", "nftables", "rejected", &em);
                            make_err(em)
                        }
                        Err(e) => {
                            let _ = std::fs::remove_file(&tmp_path);
                            make_err(format!("nft check spawn failed: {e}"))
                        }
                    }
                }
            }
            "asce_nft_snapshot" => {
                match std::process::Command::new("nft").args(["-j", "list", "ruleset"]).output() {
                    Ok(o) if o.status.success() => {
                        let raw = String::from_utf8_lossy(&o.stdout);
                        match aegis::asce::parse_nft_snapshot_json(&raw) {
                            Ok(v) => make_ok(v),
                            Err(e) => make_err(e),
                        }
                    }
                    Ok(o) => make_err(format!("nft -j failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                    Err(e) => make_err(format!("nft spawn failed: {e}")),
                }
            }
            "asce_conntrack_list" => {
                let filter = req.get_str("filter").unwrap_or("");
                let limit = req.get_u64("limit").unwrap_or(100) as usize;
                match std::fs::read_to_string("/proc/net/nf_conntrack") {
                    Ok(raw) => make_ok(aegis::asce::parse_conntrack_proc(&raw, filter, limit)),
                    Err(e) => make_err(format!("conntrack read failed: {e}")),
                }
            }
            "diag_ping" => {
                let target = req.get_str("target").unwrap_or("").trim();
                let count = req.get_u64("count").unwrap_or(3) as u32;
                let ipv6 = req.get_bool("ipv6").unwrap_or(false);
                match aegis::diagnostics::run_ping(target, count, ipv6) {
                    Ok(r) => make_ok(r),
                    Err(e) => make_err(e),
                }
            }
            "lb_apply" => {
                let cfg = aegis::lb::load_config();
                let enabled = cfg.get_bool("enabled").unwrap_or(false);
                match aegis::lb::render_haproxy_cfg(&cfg) {
                    Err(e) => make_err(e),
                    Ok(rendered) => {
                        let _ = std::fs::create_dir_all("/etc/haproxy/conf.d");
                        if let Err(e) = aegis::store::atomic_write_file(std::path::Path::new(aegis::lb::HAPROXY_AEGIS_CFG), rendered.as_bytes(), Some(0o644)) {
                            make_err(format!("haproxy config write failed: {e}"))
                        } else {
                            let chk = std::process::Command::new("haproxy").args(["-c", "-f", "/etc/haproxy/haproxy.cfg", "-f", aegis::lb::HAPROXY_AEGIS_CFG]).output();
                            match chk {
                                Ok(o) if o.status.success() => {
                                    let _ = aegis::store::atomic_write_file(std::path::Path::new("/etc/default/haproxy"), b"EXTRAOPTS=\"-S /run/haproxy-master.sock -f /etc/haproxy/conf.d/aegis-lb.cfg\"\n", Some(0o644));
                                    let act = if enabled { "restart" } else { "stop" };
                                    let _ = std::process::Command::new("systemctl").args([act, "haproxy"]).output();
                                    let st_s = std::process::Command::new("systemctl").args(["is-active", "haproxy"]).output()
                                        .ok().map(|a| String::from_utf8_lossy(&a.stdout).trim().to_string()).unwrap_or_else(|| "inactive".into());
                                    st.audit.record(cid, "aegis-web", "ipc", "lb_apply", "haproxy", "ok", &st_s);
                                    make_ok(obj(vec![("validated", Value::Bool(true)), ("enabled", Value::Bool(enabled)), ("state", Value::String(st_s))]))
                                }
                                Ok(o) => make_err(format!("haproxy -c failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                                Err(e) => make_err(format!("haproxy spawn failed: {e}")),
                            }
                        }
                    }
                }
            }
            "protocol_ctl" => {
                let id = req.get_str("id").unwrap_or("").trim();
                let action = req.get_str("action").unwrap_or("status").trim();
                let unit_opt = match id {
                    "aegis-dns-proxy" | "AIP" => Some("aegis-dns-proxy"),
                    "aegis-update-server" | "AUP" => Some("aegis-update-server"),
                    "aegis-clusterd" | "ASP" => Some("aegis-clusterd"),
                    _ => None,
                };
                if matches!(id, "AGP" | "AGL" | "AAC" | "AHL") {
                    make_err(format!("'{id}' is a core mandatory engine/language and cannot be stopped as an optional daemon"))
                } else if let Some(unit) = unit_opt {
                    if !matches!(action, "start" | "stop" | "restart" | "status") {
                        make_err("unsupported protocol_ctl action")
                    } else if action == "status" {
                        let s = std::process::Command::new("systemctl").args(["is-active", unit]).output()
                            .ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_else(|| "inactive".into());
                        make_ok(obj(vec![("id", Value::String(id.into())), ("unit", Value::String(unit.into())), ("state", Value::String(s))]))
                    } else {
                        match std::process::Command::new("systemctl").args([action, unit]).output() {
                            Ok(o) if o.status.success() => {
                                st.audit.record(cid, "aegis-web", "ipc", "protocol_ctl", unit, "ok", action);
                                make_ok(obj(vec![("id", Value::String(id.into())), ("unit", Value::String(unit.into())), ("action", Value::String(action.into())), ("ok", Value::Bool(true))]))
                            }
                            Ok(o) => make_err(format!("systemctl {action} {unit} failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                            Err(e) => make_err(format!("systemctl spawn failed: {e}")),
                        }
                    }
                } else {
                    make_err(format!("unknown or non-daemon protocol '{id}'"))
                }
            }
            "diag_pcap_capture" => {
                let iface = req.get_str("interface").unwrap_or("lo");
                let count = req.get_u64("count").unwrap_or(10) as u32;
                let proto = req.get_str("proto");
                let port = req.get_u64("port").map(|p| p as u16);
                match aegis::diagnostics::run_pcap_capture(iface, count, proto, port) {
                    Ok(r) => { st.audit.record(cid, "aegis-web", "ipc", "diag_pcap_capture", iface, "ok", r.get_str("file").unwrap_or("")); make_ok(r) }
                    Err(e) => { st.audit.record(cid, "aegis-web", "ipc", "diag_pcap_capture", iface, "denied", &e); make_err(e) }
                }
            }
            "network_apply" => {
                let kind = req.get_str("kind").unwrap_or("vlan").trim();
                let action = req.get_str("action").unwrap_or("apply").trim();
                let addr = req.get_str("address_cidr").unwrap_or("").trim();
                let mtu = req.get_u64("mtu").unwrap_or(1500);
                if kind == "bridge" || kind == "bond" {
                    let ifname = req.get_str("name").unwrap_or("").trim().to_string();
                    let mode = req.get_str("mode").unwrap_or("active-backup").trim();
                    let valid_name = !ifname.is_empty()
                        && ifname.len() <= 15
                        && aegis::policy::validate_interface_name(&ifname).is_ok()
                        && !matches!(ifname.as_str(), "ens18" | "ens19" | "ens20" | "eth0" | "lo");
                    if !valid_name {
                        make_err("invalid or protected bridge/bond interface name")
                    } else {
                        let netdev_p = format!("/etc/systemd/network/50-aegis-{ifname}.netdev");
                        let network_p = format!("/etc/systemd/network/50-aegis-{ifname}.network");
                        if action == "delete" {
                            let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", &ifname]).output();
                            let _ = std::fs::remove_file(&netdev_p);
                            let _ = std::fs::remove_file(&network_p);
                            let _ = std::process::Command::new("networkctl").arg("reload").output();
                            st.audit.record(cid, "aegis-web", "ipc", "network_apply", &ifname, "ok", "bridge/bond deleted");
                            make_ok(obj(vec![("interface", Value::String(ifname)), ("kind", Value::String(kind.into())), ("action", Value::String("deleted".into()))]))
                        } else if !addr.is_empty() && (aegis::policy::parse_cidr_or_ip(addr).is_err() || addr.starts_with("10.120.1.")) {
                            make_err("invalid or protected management CIDR")
                        } else {
                            let _ = std::fs::create_dir_all("/etc/systemd/network");
                            let nd = if kind == "bond" {
                                let m = if matches!(mode, "active-backup" | "802.3ad" | "balance-rr") { mode } else { "active-backup" };
                                format!("[NetDev]\nName={ifname}\nKind=bond\nMTUBytes={mtu}\n\n[Bond]\nMode={m}\n")
                            } else {
                                format!("[NetDev]\nName={ifname}\nKind=bridge\nMTUBytes={mtu}\n")
                            };
                            let nk = if addr.is_empty() {
                                format!("[Match]\nName={ifname}\n\n[Network]\nConfigureWithoutCarrier=yes\n")
                            } else {
                                format!("[Match]\nName={ifname}\n\n[Network]\nAddress={addr}\nConfigureWithoutCarrier=yes\n")
                            };
                            if let Err(e) = aegis::store::atomic_write_file(std::path::Path::new(&netdev_p), nd.as_bytes(), Some(0o644)) {
                                make_err(format!("netdev write failed: {e}"))
                            } else if let Err(e) = aegis::store::atomic_write_file(std::path::Path::new(&network_p), nk.as_bytes(), Some(0o644)) {
                                let _ = std::fs::remove_file(&netdev_p);
                                make_err(format!("network write failed: {e}"))
                            } else {
                                let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", &ifname]).output();
                                let mut ip_args = vec!["link", "add", "name", ifname.as_str(), "type", kind];
                                let safe_mode = if matches!(mode, "active-backup" | "802.3ad" | "balance-rr") { mode } else { "active-backup" };
                                if kind == "bond" {
                                    ip_args.push("mode");
                                    ip_args.push(safe_mode);
                                }
                                match std::process::Command::new("/usr/sbin/ip").args(&ip_args).output() {
                                    Ok(o) if o.status.success() => {
                                        let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "set", "dev", &ifname, "mtu", &mtu.to_string(), "up"]).output();
                                        if !addr.is_empty() {
                                            let _ = std::process::Command::new("/usr/sbin/ip").args(["addr", "replace", addr, "dev", &ifname]).output();
                                        }
                                        let _ = std::process::Command::new("networkctl").arg("reload").output();
                                        st.audit.record(cid, "aegis-web", "ipc", "network_apply", &ifname, "ok", kind);
                                        make_ok(obj(vec![
                                            ("interface", Value::String(ifname)),
                                            ("kind", Value::String(kind.into())),
                                            ("address", Value::String(addr.into())),
                                            ("status", Value::String("applied_and_up".into())),
                                        ]))
                                    }
                                    Ok(o) => {
                                        let _ = std::fs::remove_file(&netdev_p);
                                        let _ = std::fs::remove_file(&network_p);
                                        make_err(format!("{kind} create failed: {}", String::from_utf8_lossy(&o.stderr).trim()))
                                    }
                                    Err(e) => make_err(format!("ip link spawn failed: {e}")),
                                }
                            }
                        }
                    }
                } else {
                let parent = req.get_str("parent_if").unwrap_or("").trim();
                let vid = req.get_u64("vlan_id").unwrap_or(0) as u16;
                let vlan_if = req.get_str("name").map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("{parent}.{vid}"));
                let is_safe_vlan = !parent.is_empty()
                    && (1..=4094).contains(&vid)
                    && aegis::policy::validate_interface_name(parent).is_ok()
                    && vlan_if.len() <= 15
                    && !matches!(vlan_if.as_str(), "ens18" | "ens19" | "ens20" | "eth0" | "lo");
                if !is_safe_vlan {
                    make_err("invalid or protected interface/VLAN parameters (1..4094)")
                } else {
                    let netdev_p = format!("/etc/systemd/network/50-aegis-{vlan_if}.netdev");
                    let network_p = format!("/etc/systemd/network/50-aegis-{vlan_if}.network");
                    if action == "delete" {
                        let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", &vlan_if]).output();
                        let _ = std::fs::remove_file(&netdev_p);
                        let _ = std::fs::remove_file(&network_p);
                        let _ = std::process::Command::new("networkctl").arg("reload").output();
                        st.audit.record(cid, "aegis-web", "ipc", "network_apply", &vlan_if, "ok", "vlan deleted");
                        make_ok(obj(vec![("interface", Value::String(vlan_if)), ("action", Value::String("deleted".into()))]))
                    } else if addr.is_empty() || aegis::policy::parse_cidr_or_ip(addr).is_err() || addr.starts_with("10.120.1.") {
                        make_err("invalid or protected management CIDR")
                    } else {
                        let _ = std::fs::create_dir_all("/etc/systemd/network");
                        let nd = format!("[NetDev]\nName={vlan_if}\nKind=vlan\nMTUBytes={mtu}\n\n[VLAN]\nId={vid}\n");
                        let nk = format!("[Match]\nName={vlan_if}\n\n[Network]\nAddress={addr}\nConfigureWithoutCarrier=yes\n");
                        if let Err(e) = aegis::store::atomic_write_file(std::path::Path::new(&netdev_p), nd.as_bytes(), Some(0o644)) {
                            make_err(format!("netdev write failed: {e}"))
                        } else if let Err(e) = aegis::store::atomic_write_file(std::path::Path::new(&network_p), nk.as_bytes(), Some(0o644)) {
                            let _ = std::fs::remove_file(&netdev_p);
                            make_err(format!("network write failed: {e}"))
                        } else {
                            let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", &vlan_if]).output();
                            let add = std::process::Command::new("/usr/sbin/ip").args(["link", "add", "link", parent, "name", &vlan_if, "type", "vlan", "id", &vid.to_string()]).output();
                            match add {
                                Ok(o) if o.status.success() => {
                                    let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "set", "dev", &vlan_if, "mtu", &mtu.to_string(), "up"]).output();
                                    let ipr = std::process::Command::new("/usr/sbin/ip").args(["addr", "replace", addr, "dev", &vlan_if]).output();
                                    match ipr {
                                        Ok(io) if io.status.success() => {
                                            let _ = std::process::Command::new("networkctl").arg("reload").output();
                                            st.audit.record(cid, "aegis-web", "ipc", "network_apply", &vlan_if, "ok", addr);
                                            make_ok(obj(vec![
                                                ("interface", Value::String(vlan_if)),
                                                ("parent", Value::String(parent.into())),
                                                ("vlan_id", Value::Number(vid as f64)),
                                                ("address", Value::String(addr.into())),
                                                ("status", Value::String("applied_and_up".into())),
                                            ]))
                                        }
                                        Ok(io) => {
                                            let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", &vlan_if]).output();
                                            let _ = std::fs::remove_file(&netdev_p);
                                            let _ = std::fs::remove_file(&network_p);
                                            make_err(format!("ip addr failed (rolled back): {}", String::from_utf8_lossy(&io.stderr).trim()))
                                        }
                                        Err(e) => {
                                            let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", &vlan_if]).output();
                                            make_err(format!("ip addr spawn failed: {e}"))
                                        }
                                    }
                                }
                                Ok(o) => {
                                    let _ = std::fs::remove_file(&netdev_p);
                                    let _ = std::fs::remove_file(&network_p);
                                    make_err(format!("vlan create failed: {}", String::from_utf8_lossy(&o.stderr).trim()))
                                }
                                Err(e) => make_err(format!("ip link spawn failed: {e}")),
                            }
                        }
                    }
                }
                }
            }
            "apt_ctl" => {
                const ALLOW_PKGS: &[&str] = &[
                    "mtr-tiny", "vnstat", "lldpd", "tcpdump", "iperf3", "bind9-dnsutils",
                    "wireguard-tools", "suricata", "chrony", "unbound", "dnsmasq-base",
                    "radvd", "haproxy", "frr", "freeradius",
                ];
                let action = req.get_str("action").unwrap_or("list").trim();
                let pkg = req.get_str("package").unwrap_or("").trim();
                if action == "list" {
                    let mut rows = Vec::new();
                    for p in ALLOW_PKGS {
                        let q = std::process::Command::new("dpkg-query")
                            .args(["-W", "-f=${Status}|${Version}", p])
                            .output();
                        let (installed, ver) = match q {
                            Ok(o) if o.status.success() => {
                                let txt = String::from_utf8_lossy(&o.stdout);
                                let mut parts = txt.splitn(2, '|');
                                let st_s = parts.next().unwrap_or("");
                                let v_s = parts.next().unwrap_or("").trim().to_string();
                                (st_s.contains("installed"), v_s)
                            }
                            _ => (false, String::new()),
                        };
                        rows.push(obj(vec![
                            ("package", Value::String((*p).into())),
                            ("installed", Value::Bool(installed)),
                            ("version", Value::String(ver)),
                        ]));
                    }
                    make_ok(obj(vec![("packages", Value::Array(rows))]))
                } else if !ALLOW_PKGS.contains(&pkg) {
                    st.audit.record(cid, "aegis-web", "ipc", "apt_ctl", pkg, "denied", "package not allowlisted");
                    make_err(format!("package '{pkg}' is not in the signed APT allowlist"))
                } else if action == "simulate" {
                    match std::process::Command::new("apt-get")
                        .env("DEBIAN_FRONTEND", "noninteractive")
                        .args(["install", "-s", "-y", "--no-install-recommends", pkg])
                        .output()
                    {
                        Ok(o) => make_ok(obj(vec![
                            ("package", Value::String(pkg.into())),
                            ("action", Value::String("simulate".into())),
                            ("ok", Value::Bool(o.status.success())),
                            ("output", Value::String(String::from_utf8_lossy(&o.stdout).chars().take(4096).collect())),
                            ("stderr", Value::String(String::from_utf8_lossy(&o.stderr).chars().take(1024).collect())),
                        ])),
                        Err(e) => make_err(format!("apt-get simulate failed: {e}")),
                    }
                } else if action == "install" || action == "remove" {
                    let args: Vec<&str> = if action == "install" {
                        vec!["install", "-y", "--no-install-recommends", pkg]
                    } else {
                        vec!["remove", "-y", pkg]
                    };
                    match std::process::Command::new("apt-get")
                        .env("DEBIAN_FRONTEND", "noninteractive")
                        .args(&args)
                        .output()
                    {
                        Ok(o) if o.status.success() => {
                            let ver = std::process::Command::new("dpkg-query")
                                .args(["-W", "-f=${Version}", pkg])
                                .output()
                                .ok().filter(|v| v.status.success())
                                .map(|v| String::from_utf8_lossy(&v.stdout).trim().to_string())
                                .unwrap_or_default();
                            st.audit.record(cid, "aegis-web", "ipc", "apt_ctl", pkg, "ok", action);
                            make_ok(obj(vec![
                                ("package", Value::String(pkg.into())),
                                ("action", Value::String(action.into())),
                                ("ok", Value::Bool(true)),
                                ("version", Value::String(ver)),
                                ("output", Value::String(String::from_utf8_lossy(&o.stdout).chars().take(4096).collect())),
                            ]))
                        }
                        Ok(o) => make_err(format!("apt-get {action} {pkg} failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                        Err(e) => make_err(format!("apt-get spawn failed: {e}")),
                    }
                } else {
                    make_err("unsupported apt_ctl action")
                }
            }
            "vpn_apply" => {
                let action = req.get_str("action").unwrap_or("apply").trim();
                let vp = aegis::vpn::VpnState::load_from(&aegis::vpn::default_vpn_state_path());
                let iface = vp.interface.as_str();
                if aegis::policy::validate_interface_name(iface).is_err() || matches!(iface, "ens18" | "ens19" | "ens20" | "eth0" | "lo") {
                    make_err("invalid or protected WireGuard interface name")
                } else if action == "down" {
                    let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", iface]).output();
                    st.audit.record(cid, "aegis-web", "ipc", "vpn_apply", iface, "ok", "down");
                    make_ok(obj(vec![("interface", Value::String(iface.into())), ("state", Value::String("down".into()))]))
                } else {
                    let _ = std::fs::create_dir_all("/etc/wireguard");
                    let key_p = format!("/etc/wireguard/{iface}.key");
                    if !std::path::Path::new(&key_p).exists() {
                        if let Ok(gk) = std::process::Command::new("wg").arg("genkey").output() {
                            if gk.status.success() {
                                let _ = aegis::store::atomic_write_file(std::path::Path::new(&key_p), &gk.stdout, Some(0o600));
                            }
                        }
                    }
                    let priv_k = std::fs::read_to_string(&key_p).unwrap_or_default().trim().to_string();
                    if priv_k.is_empty() {
                        make_err("failed to load or generate WireGuard private key")
                    } else {
                        let pub_k = std::process::Command::new("sh")
                            .args(["-c", "printf '%s' \"$1\" | wg pubkey", "wg", &priv_k])
                            .output()
                            .ok().filter(|o| o.status.success())
                            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                            .unwrap_or_default();
                        let mut wg_set = format!("[Interface]\nPrivateKey = {priv_k}\nListenPort = {}\n", vp.listen_port);
                        for p in vp.peers.iter().filter(|p| p.enabled) {
                            wg_set.push_str(&format!("\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\n", p.public_key, p.allowed_ips));
                            if !p.endpoint.is_empty() {
                                wg_set.push_str(&format!("Endpoint = {}\n", p.endpoint));
                            }
                        }
                        let set_p = format!("/etc/wireguard/{iface}.setconf");
                        if let Err(e) = aegis::store::atomic_write_file(std::path::Path::new(&set_p), wg_set.as_bytes(), Some(0o600)) {
                            make_err(format!("wireguard conf write failed: {e}"))
                        } else {
                            let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "add", iface, "type", "wireguard"]).output();
                            let _ = std::process::Command::new("/usr/sbin/ip").args(["addr", "replace", &vp.address, "dev", iface]).output();
                            let sc = std::process::Command::new("wg").args(["setconf", iface, &set_p]).output();
                            let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "set", "up", "dev", iface]).output();
                            match sc {
                                Ok(o) if o.status.success() => {
                                    let dump = std::process::Command::new("wg").args(["show", iface]).output()
                                        .ok().map(|d| String::from_utf8_lossy(&d.stdout).to_string()).unwrap_or_default();
                                    st.audit.record(cid, "aegis-web", "ipc", "vpn_apply", iface, "ok", "applied");
                                    make_ok(obj(vec![
                                        ("interface", Value::String(iface.into())),
                                        ("public_key", Value::String(pub_k)),
                                        ("state", Value::String("up".into())),
                                        ("wg_show", Value::String(dump)),
                                    ]))
                                }
                                Ok(o) => make_err(format!("wg setconf failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                                Err(e) => make_err(format!("wg spawn failed: {e}")),
                            }
                        }
                    }
                }
            }
            "ids_apply" => {
                let p = aegis::suricata::default_ids_config_path();
                let cfg = aegis::suricata::SuricataConfig::load_from(&p);
                let _ = std::fs::create_dir_all("/var/lib/aegis/suricata");
                let mut rules_txt = String::from("# Managed by AEGIS Suricata IDS/IPS\n");
                for r in &cfg.custom_rules {
                    rules_txt.push_str(r);
                    rules_txt.push('\n');
                }
                if let Err(e) = aegis::store::atomic_write_file(&cfg.custom_rules_path, rules_txt.as_bytes(), Some(0o640)) {
                    make_err(format!("rules write failed: {e}"))
                } else {
                    let chk = std::process::Command::new("suricata")
                        .args(["-T", "-l", "/tmp", "-S", &cfg.custom_rules_path.display().to_string()])
                        .output();
                    match chk {
                        Ok(o) if o.status.success() => {
                            let _ = std::process::Command::new("nft").args(["delete", "table", "inet", "aegis_ips"]).output();
                            if cfg.mode == aegis::suricata::IdsMode::Ips {
                                let qid = cfg.nfqueue_id;
                                let nft_ips = format!(
                                    "table inet aegis_ips {{\n  chain forward_ips {{\n    type filter hook forward priority -10; policy accept;\n    queue num {qid} bypass\n  }}\n}}\n"
                                );
                                let ips_p = "/var/lib/aegis/suricata/ips.nft";
                                let _ = aegis::store::atomic_write_file(std::path::Path::new(ips_p), nft_ips.as_bytes(), Some(0o640));
                                let _ = std::process::Command::new("nft").args(["-f", ips_p]).output();
                            }
                            st.audit.record(cid, "aegis-web", "ipc", "ids_apply", cfg.mode.as_str(), "ok", "suricata validated & applied");
                            make_ok(obj(vec![
                                ("mode", Value::String(cfg.mode.as_str().into())),
                                ("rules_path", Value::String(cfg.custom_rules_path.display().to_string())),
                                ("custom_rule_count", Value::Number(cfg.custom_rules.len() as f64)),
                                ("nfqueue_active", Value::Bool(cfg.mode == aegis::suricata::IdsMode::Ips)),
                                ("validated", Value::Bool(true)),
                            ]))
                        }
                        Ok(o) => make_err(format!("suricata -T failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                        Err(e) => make_err(format!("suricata spawn failed: {e}")),
                    }
                }
            }

            _ => make_err("unsupported op"),
        }
    };

    let _ = writeln!(stream, "{}", resp.to_json_string());
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = env::args().collect();
    let state_dir = PathBuf::from(
        env::var("AEGIS_FW_STATE_DIR").unwrap_or_else(|_| "/var/lib/aegis/firewall".into()),
    );
    let table_name = env::var("AEGIS_NFT_TABLE").unwrap_or_else(|_| "aegis".into());
    let apply_enabled = env::var("AEGIS_ENABLE_NFT_APPLY").as_deref() == Ok("1");
    let sock_path = PathBuf::from(
        env::var("AEGIS_FW_SOCKET").unwrap_or_else(|_| "/run/aegis/fw-agent.sock".into()),
    );
    let audit_path = state_dir.join("fw-agent-audit.jsonl");

    if args.get(1).map(String::as_str) == Some("restore") {
        let engine = FirewallEngine::new(&state_dir, &table_name);
        let tg_path = std::path::Path::new("/var/lib/aegis/tunnel_guardian/active.nft");
        if let Ok(content) = std::fs::read_to_string(tg_path) {
            if content.contains("table inet aegis_tunnel_guard") {
                if let Ok(chk) = std::process::Command::new("nft").args(["-c", "-f", &tg_path.display().to_string()]).output() {
                    if chk.status.success() {
                        let _ = std::process::Command::new("nft").args(["delete", "table", "inet", "aegis_tunnel_guard"]).output();
                        match std::process::Command::new("nft").args(["-f", &tg_path.display().to_string()]).output() {
                            Ok(o) if o.status.success() => println!("aegis-fw-agent: restored aegis_tunnel_guard"),
                            Ok(o) => eprintln!("aegis-fw-agent: tunnel_guardian restore failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
                            Err(e) => eprintln!("aegis-fw-agent: tunnel_guardian restore spawn failed: {e}"),
                        }
                    } else {
                        eprintln!("aegis-fw-agent: tunnel_guardian active.nft validation failed: {}", String::from_utf8_lossy(&chk.stderr).trim());
                    }
                }
            }
        }
        match engine.restore_persisted() {
            Ok(()) => {
                println!("aegis-fw-agent: persisted ruleset restored");
                return Ok(());
            }
            Err(e) => {
                eprintln!("aegis-fw-agent: nothing restored ({e})");
                return Ok(());
            }
        }
    }

    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)?;
    // Restricted mode: owner/group only (no world access).
    let mode: u32 = env::var("AEGIS_FW_SOCKET_MODE")
        .ok()
        .and_then(|s| u32::from_str_radix(s.trim_start_matches("0o"), 8).ok())
        .unwrap_or(0o660);
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(mode));

    let shared = Arc::new(Mutex::new(AgentState {
        engine: FirewallEngine::new(state_dir, table_name),
        audit: AuditLog::new(audit_path, 5000),
        apply_enabled,
    }));

    // Automatic timed rollback watchdog inside the privileged agent.
    let wd = Arc::clone(&shared);
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(2));
        if let Ok(st) = wd.lock() {
            if st.apply_enabled {
                if let Ok(true) = st.engine.rollback_if_expired() {
                    st.audit.record(
                        "watchdog",
                        "aegis-fw-agent",
                        "system",
                        "auto_rollback",
                        &st.engine.table_name,
                        "ok",
                        "timed confirmation expired; reverted to known-good",
                    );
                }
            }
        }
    });

    println!(
        "aegis-fw-agent listening on {} (mode {:o}, apply_enabled={})",
        sock_path.display(),
        mode,
        apply_enabled
    );
    for incoming in listener.incoming() {
        if let Ok(stream) = incoming {
            let st = Arc::clone(&shared);
            thread::spawn(move || handle_client(stream, st));
        }
    }
    Ok(())
}
