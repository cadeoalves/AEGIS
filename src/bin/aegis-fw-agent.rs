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
    dns_ai_state: Value,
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
        fs::copy(target, backup_path).map_err(|e|format!("backup failed: {e}"))?;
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

    if unit == "unbound" {
        let checked=std::process::Command::new("unbound-checkconf").output();
        if !checked.as_ref().map(|o|o.status.success()).unwrap_or(false) {
            if had_prev {fs::copy(backup_path,target).map_err(|e|e.to_string())?;} else {fs::remove_file(target).map_err(|e|e.to_string())?;}
            return Err(format!("unbound validation failed: {}",checked.map(|o|String::from_utf8_lossy(&o.stderr).into_owned()).unwrap_or_else(|e|e.to_string())));
        }
    }
    if should_run {
        // Policy-only updates must not discard the recursive cache each time a
        // temporary AI rule is added or expires. Listener changes still restart.
        let keep_cache = unit == "unbound"
            && target == std::path::Path::new(aegis::dns_shield::UNBOUND_SHIELD_CONF)
            && std::process::Command::new("unbound-control").arg("status").output()
                .map(|o|o.status.success()).unwrap_or(false);
        let activate = || {
            if keep_cache {
                std::process::Command::new("unbound-control").arg("reload_keep_cache").output()
            } else {
                std::process::Command::new("systemctl").args(["restart", unit]).output()
            }
        };
        let out = activate();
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
                    let _ = activate();
                    Err(format!("service {unit} did not reach active state (got '{st}'); rolled back"))
                }
            }
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if had_prev { let _ = fs::copy(backup_path, target); } else { let _ = fs::remove_file(target); }
                let _ = activate();
                Err(format!("systemctl restart {unit} failed ({err}); rolled back previous config"))
            }
            Err(e) => {
                if had_prev { let _ = fs::copy(backup_path, target); } else { let _ = fs::remove_file(target); }
                Err(format!("systemctl spawn failed ({e}); rolled back previous config"))
            }
        }
    } else {
        let active = std::process::Command::new("systemctl").args(["is-active", unit]).output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        if matches!(active.as_str(), "active" | "activating" | "reloading") {
            let stopped = std::process::Command::new("systemctl").args(["stop", unit]).output()
                .map(|o| o.status.success()).unwrap_or(false);
            if !stopped || std::process::Command::new("systemctl").args(["is-active", "--quiet", unit]).status().map(|s| s.success()).unwrap_or(true) {
                if had_prev { let _ = fs::copy(backup_path, target); } else { let _ = fs::remove_file(target); }
                return Err(format!("service {unit} failed to stop; restored previous config"));
            }
        }
        Ok(obj(vec![
            ("status", Value::String("staged_disabled".into())),
            ("unit", Value::String(unit.into())),
            ("target", Value::String(target.display().to_string())),
            ("state", Value::String("disabled".into())),
            ("rolled_back", Value::Bool(false)),
        ]))
    }
}

fn sync_dns_guard(lans:&[aegis::dns_shield::DnsLan],enabled:bool)->Result<(),String>{
    let content=aegis::dns_shield::render_dns_redirect(lans,enabled);
    use std::{io::Write,process::Stdio};
    // Supply rules directly over stdin (no root writes through a web-writable path).
    for args in [vec!["-c","-f","-"],vec!["-f","-"]] {
        let mut child=std::process::Command::new("nft").args(args).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().map_err(|e|e.to_string())?;
        child.stdin.take().ok_or("nft stdin unavailable")?.write_all(content.as_bytes()).map_err(|e|e.to_string())?;
        let o=child.wait_with_output().map_err(|e|e.to_string())?;
        if !o.status.success(){return Err(format!("DNS redirect failed: {}",String::from_utf8_lossy(&o.stderr)));}
    }
    Ok(())
}
fn apply_native_dns_policy(cfg:&Value)->Result<Value,String> {
    use aegis::dns_shield as dns;
    let target=std::path::Path::new(dns::UNBOUND_SHIELD_CONF);
    let listener=std::path::Path::new(dns::NATIVE_LISTEN_CONF);
    let rendered=dns::render_unbound_shield_conf(cfg);
    let backup=std::path::Path::new("/var/lib/aegis/backups");
    let lans=dns::native_dns_lans();
    let enabled=cfg.get_bool("enabled").unwrap_or(true);
    let redirect=enabled && cfg.get_bool("block_external_dns_53").unwrap_or(true);
    let mut changed=false;
    // Do not guess interfaces or overwrite the last working listener when assignments and kernel disagree.
    if !lans.is_empty() && listener.exists() {
        let desired=dns::render_native_dns_listeners(&lans);
        if fs::read_to_string(listener).ok().as_deref()!=Some(desired.as_str()) {
            sync_dns_guard(&[],false)?;
            apply_service_file_transactional(listener,backup,&backup.join("aegis-installer-lan.conf.prev"),desired.as_bytes(),"unbound",true)?;
            changed=true;
        }
    }
    if fs::read_to_string(target).ok().as_deref()!=Some(rendered.as_str()) ||
        !std::process::Command::new("systemctl").args(["is-active","--quiet","unbound"]).status().map(|s|s.success()).unwrap_or(false) {
        // Preserve the existing redirect while a policy is being updated.
        // On a failed reload the transactional helper restores the previous config.
        apply_service_file_transactional(target,backup,&backup.join("aegis-unbound-shield.conf.prev"),rendered.as_bytes(),"unbound",true)?;
        changed=true;
    }
    // Both resolver-local positive and null-block canaries must succeed before
    // rewiring traffic. Canaries are excluded from reported client counters.
    let mut healthy=Vec::new();
    if redirect {for lan in &lans {
        if dns::native_dns_ready(lan.addr) {healthy.push(lan.clone());}
    }}
    let verified=redirect&&!lans.is_empty()&&healthy.len()==lans.len();
    sync_dns_guard(&healthy,redirect)?;
    let result=obj(vec![("status",Value::String(if changed{"applied_and_running"}else{"unchanged_and_running"}.into())),("timestamp",Value::Number(aegis::auth::now_epoch() as f64)),("redirect_requested",Value::Bool(redirect)),("redirect_verified",Value::Bool(verified)),("lan_count",Value::Number(lans.len() as f64)),("verified_count",Value::Number(healthy.len() as f64)),("health_check",Value::String("local DNS canaries A/AAAA".into())),("forwarded_ipv6_dns_blocked",Value::Bool(verified)),("forwarded_dot_doq_blocked",Value::Bool(verified)),("arbitrary_https_doh_blocked",Value::Bool(false))]);
    let path=std::path::Path::new("/var/lib/aegis/dns_shield/enforcement.json");
    // Report contains counts, not private client DNS histories.
    let tmp=path.with_extension(format!("{}.{}.tmp",std::process::id(),aegis::auth::now_epoch()));
    use std::os::unix::fs::OpenOptionsExt;
    use std::io::Write;
    if let Ok(mut f)=fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp) {
        if f.write_all(result.to_json_string().as_bytes()).is_ok() && f.sync_all().is_ok(){let _=fs::rename(&tmp,path);}
        let _=fs::remove_file(&tmp);
    }
    if redirect&&!verified{return Err(format!("DNS redirect not fully enforced: {}/{} LAN resolvers verified. Unverified networks were not redirected.",healthy.len(),lans.len()));}
    Ok(result)
}

fn publish_dns_ai_state(v:&Value)->Result<(),String> {
    // No follow of a pre-created temp symlink in the web-writable state directory.
    let target=std::path::Path::new(aegis::dns_shield::AI_STATE_FILE);
    let tmp=target.with_extension(format!("{}.{}.tmp",std::process::id(),aegis::auth::now_epoch()));
    use std::os::unix::fs::OpenOptionsExt;
    let mut f=fs::OpenOptions::new().create_new(true).write(true).mode(0o640).open(&tmp).map_err(|e|e.to_string())?;
    let result=(|| {
        f.write_all(v.to_json_string().as_bytes())?;
        f.sync_all()?;
        // Recent client queries are sensitive: root-owned, readable only by the AEGIS group.
        let group=std::process::Command::new("chgrp").arg("aegis").arg(&tmp).status()?;
        if !group.success(){return Err(std::io::Error::other("cannot assign DNS stats to aegis group"));}
        fs::rename(&tmp,target)
    })();
    if result.is_err(){let _=fs::remove_file(&tmp);}
    result.map_err(|e|e.to_string())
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
        let Ok(mut st) = state.lock() else {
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
                let val = match aegis::services::validate_dhcpv4_config(&cfg) {
                    Ok(()) => {
                        let live = aegis::network::discover_interfaces();
                        let invalid = aegis::services::dhcp_scopes(&cfg).into_iter().filter(|s| cfg.get("scopes").is_some() && s.get_bool("enabled")==Some(true)).find(|s| {
                            let name=s.get_str("interface").unwrap_or("");
                            !live.iter().any(|i| i.name==name && i.ipv4.iter().any(|cidr| aegis::services::dhcp_subnet_matches(s,cidr)))
                        });
                        if let Some(scope)=invalid {
                            obj(vec![("valid",Value::Bool(false)),("message",Value::String(format!("DHCP interface {} does not have the configured IPv4 subnet in the Linux kernel", scope.get_str("interface").unwrap_or(""))))])
                        } else { aegis::services::validate_dnsmasq_cfg(&rendered) }
                    },
                    Err(e) => obj(vec![("valid", Value::Bool(false)), ("message", Value::String(e))]),
                };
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
                    let enabled = cfg.get_bool("enabled").unwrap_or(false);
                    let unit_exists = std::process::Command::new("systemctl").args(["show", "-p", "LoadState", "--value", unit]).output()
                        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "loaded").unwrap_or(false);
                    let res = if enabled && !unit_exists {
                        Err("DHCP service unavailable: install signed Debian package dnsmasq (not only dnsmasq-base)".to_string())
                    } else {
                        apply_service_file_transactional(target, backup_dir, &backup_path, rendered.as_bytes(), unit, enabled)
                    };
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
                if aegis::dns_shield::native_unbound() {
                    let mode=aegis::dns_shield::load_ai_mode();
                    let next=aegis::dns_shield::autonomous_cycle(&cfg,mode,&Value::Null,&st.dns_ai_state,aegis::auth::now_epoch());
                    let effective=aegis::dns_shield::with_ai_rules(&cfg,&next);
                    match apply_native_dns_policy(&effective) {
                        Ok(info)=>{st.dns_ai_state=next;st.audit.record(cid,"aegis-web","ipc","dns_shield_apply","unbound","ok","native resolver applied");make_ok(info)}
                        Err(e)=>{st.audit.record(cid,"aegis-web","ipc","dns_shield_apply","unbound","rollback",&e);make_err(e)}
                    }
                } else {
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
                        && (576..=65535).contains(&mtu)
                        && aegis::policy::validate_interface_name(&ifname).is_ok()
                        && !matches!(ifname.as_str(), "ens18" | "ens19" | "ens20" | "eth0" | "lo");
                    if !valid_name {
                        make_err("invalid or protected bridge/bond interface name")
                    } else {
                        let backend = aegis::network::detect_network_backend();
                        let ifup_p = format!("/etc/network/interfaces.d/aegis-{ifname}.cfg");
                        let netdev_p = format!("/etc/systemd/network/50-aegis-{ifname}.netdev");
                        let network_p = format!("/etc/systemd/network/50-aegis-{ifname}.network");
                        if action == "delete" {
                            let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", &ifname]).output();
                            let _ = std::fs::remove_file(&ifup_p);
                            let _ = std::fs::remove_file(&netdev_p);
                            let _ = std::fs::remove_file(&network_p);
                            if backend != "ifupdown" {
                                let _ = std::process::Command::new("networkctl").arg("reload").output();
                            }
                            st.audit.record(cid, "aegis-web", "ipc", "network_apply", &ifname, "ok", "bridge/bond deleted");
                            make_ok(obj(vec![("interface", Value::String(ifname)), ("kind", Value::String(kind.into())), ("action", Value::String("deleted".into()))]))
                        } else if !addr.is_empty() && (aegis::policy::parse_cidr_or_ip(addr).is_err() || addr.starts_with("10.120.1.")) {
                            make_err("invalid or protected management CIDR")
                        } else {
                            let safe_mode = if matches!(mode, "active-backup" | "802.3ad" | "balance-rr") { mode } else { "active-backup" };
                            let write_res = if backend == "ifupdown" {
                                let _ = std::fs::create_dir_all("/etc/network/interfaces.d");
                                let mut cfg = format!("auto {ifname}\n");
                                if addr.is_empty() {
                                    cfg.push_str(&format!("iface {ifname} inet manual\n"));
                                } else {
                                    cfg.push_str(&format!("iface {ifname} inet static\n    address {addr}\n"));
                                }
                                cfg.push_str(&format!("    mtu {mtu}\n"));
                                if kind == "bond" {
                                    cfg.push_str(&format!("    bond-mode {safe_mode}\n    bond-miimon 100\n"));
                                } else {
                                    cfg.push_str("    bridge_ports none\n    bridge_stp off\n");
                                }
                                aegis::store::atomic_write_file(std::path::Path::new(&ifup_p), cfg.as_bytes(), Some(0o644))
                            } else {
                                let _ = std::fs::create_dir_all("/etc/systemd/network");
                                let nd = if kind == "bond" {
                                    format!("[NetDev]\nName={ifname}\nKind=bond\nMTUBytes={mtu}\n\n[Bond]\nMode={safe_mode}\n")
                                } else {
                                    format!("[NetDev]\nName={ifname}\nKind=bridge\nMTUBytes={mtu}\n")
                                };
                                let nk = if addr.is_empty() {
                                    format!("[Match]\nName={ifname}\n\n[Network]\nConfigureWithoutCarrier=yes\n")
                                } else {
                                    format!("[Match]\nName={ifname}\n\n[Network]\nAddress={addr}\nConfigureWithoutCarrier=yes\n")
                                };
                                aegis::store::atomic_write_file(std::path::Path::new(&netdev_p), nd.as_bytes(), Some(0o644))
                                    .and_then(|_| aegis::store::atomic_write_file(std::path::Path::new(&network_p), nk.as_bytes(), Some(0o644)))
                            };
                            if let Err(e) = write_res {
                                make_err(format!("network config write failed: {e}"))
                            } else {
                                let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", &ifname]).output();
                                let mut ip_args = vec!["link", "add", "name", ifname.as_str(), "type", kind];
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
                                        if backend != "ifupdown" {
                                            let _ = std::process::Command::new("networkctl").arg("reload").output();
                                        }
                                        st.audit.record(cid, "aegis-web", "ipc", "network_apply", &ifname, "ok", kind);
                                        make_ok(obj(vec![
                                            ("interface", Value::String(ifname)),
                                            ("kind", Value::String(kind.into())),
                                            ("address", Value::String(addr.into())),
                                            ("backend", Value::String(backend.to_string())),
                                            ("status", Value::String("applied_and_up".into())),
                                        ]))
                                    }
                                    Ok(o) => {
                                        let _ = std::fs::remove_file(&ifup_p);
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
                let vid = req.get_u64("vlan_id").unwrap_or(0);
                let vlan_if = req.get_str("name").map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("{parent}.{vid}"));
                let is_safe_vlan = !parent.is_empty()
                    && (1..=4094).contains(&vid)
                    && aegis::policy::validate_interface_name(parent).is_ok()
                    && vlan_if.len() <= 15
                    && aegis::policy::validate_interface_name(&vlan_if).is_ok()
                    && (576..=65535).contains(&mtu)
                    && !matches!(vlan_if.as_str(), "ens18" | "ens19" | "ens20" | "eth0" | "lo");
                if !is_safe_vlan {
                    make_err("invalid or protected interface/VLAN parameters (1..4094)")
                } else {
                    let backend = aegis::network::detect_network_backend();
                    let ifup_p = format!("/etc/network/interfaces.d/aegis-{vlan_if}.cfg");
                    let netdev_p = format!("/etc/systemd/network/50-aegis-{vlan_if}.netdev");
                    let network_p = format!("/etc/systemd/network/50-aegis-{vlan_if}.network");
                    if action == "delete" {
                        let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", &vlan_if]).output();
                        let _ = std::fs::remove_file(&ifup_p);
                        let _ = std::fs::remove_file(&netdev_p);
                        let _ = std::fs::remove_file(&network_p);
                        if backend != "ifupdown" {
                            let _ = std::process::Command::new("networkctl").arg("reload").output();
                        }
                        st.audit.record(cid, "aegis-web", "ipc", "network_apply", &vlan_if, "ok", "vlan deleted");
                        make_ok(obj(vec![("interface", Value::String(vlan_if)), ("action", Value::String("deleted".into()))]))
                    } else if addr.is_empty() || aegis::policy::parse_cidr_or_ip(addr).is_err() || addr.starts_with("10.120.1.") {
                        make_err("invalid or protected management CIDR")
                    } else {
                        let write_res = if backend == "ifupdown" {
                            let _ = std::fs::create_dir_all("/etc/network/interfaces.d");
                            let cfg = format!(
                                "auto {vlan_if}\niface {vlan_if} inet static\n    address {addr}\n    mtu {mtu}\n    vlan-raw-device {parent}\n"
                            );
                            aegis::store::atomic_write_file(std::path::Path::new(&ifup_p), cfg.as_bytes(), Some(0o644))
                        } else {
                            let _ = std::fs::create_dir_all("/etc/systemd/network");
                            let nd = format!("[NetDev]\nName={vlan_if}\nKind=vlan\nMTUBytes={mtu}\n\n[VLAN]\nId={vid}\n");
                            let nk = format!("[Match]\nName={vlan_if}\n\n[Network]\nAddress={addr}\nConfigureWithoutCarrier=yes\n");
                            aegis::store::atomic_write_file(std::path::Path::new(&netdev_p), nd.as_bytes(), Some(0o644))
                                .and_then(|_| aegis::store::atomic_write_file(std::path::Path::new(&network_p), nk.as_bytes(), Some(0o644)))
                        };
                        if let Err(e) = write_res {
                            make_err(format!("vlan config write failed: {e}"))
                        } else {
                            let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", &vlan_if]).output();
                            let add = std::process::Command::new("/usr/sbin/ip").args(["link", "add", "link", parent, "name", &vlan_if, "type", "vlan", "id", &vid.to_string()]).output();
                            match add {
                                Ok(o) if o.status.success() => {
                                    let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "set", "dev", &vlan_if, "mtu", &mtu.to_string(), "up"]).output();
                                    let ipr = std::process::Command::new("/usr/sbin/ip").args(["addr", "replace", addr, "dev", &vlan_if]).output();
                                    match ipr {
                                        Ok(io) if io.status.success() => {
                                            if backend != "ifupdown" {
                                                let _ = std::process::Command::new("networkctl").arg("reload").output();
                                            }
                                            st.audit.record(cid, "aegis-web", "ipc", "network_apply", &vlan_if, "ok", addr);
                                            make_ok(obj(vec![
                                                ("interface", Value::String(vlan_if)),
                                                ("parent", Value::String(parent.into())),
                                                ("vlan_id", Value::Number(vid as f64)),
                                                ("address", Value::String(addr.into())),
                                                ("backend", Value::String(backend.to_string())),
                                                ("status", Value::String("applied_and_up".into())),
                                            ]))
                                        }
                                        Ok(io) => {
                                            let _ = std::process::Command::new("/usr/sbin/ip").args(["link", "del", &vlan_if]).output();
                                            let _ = std::fs::remove_file(&ifup_p);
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
            "network_iface_apply" => {
                let cfg_val = req.get("config").unwrap_or(&req);
                match aegis::network::InterfaceConfig::from_json(cfg_val) {
                    Err(e) => make_err(e),
                    Ok(cfg) if cfg.name == "lo" => make_err("loopback interface cannot be modified"),
                    Ok(cfg) => {
                        if let Err(e) = cfg.validate(&[]) {
                            make_err(e)
                        } else {
                            let mut routes = Vec::new();
                            if let Some(arr) = req.get("routes").and_then(|v| v.as_array()) {
                                for rv in arr {
                                    if let Ok(r) = aegis::network::StaticRoute::from_json(rv) {
                                        routes.push(r);
                                    }
                                }
                            }
                            match aegis::network::render_ifupdown_iface(&cfg, &routes) {
                                Err(e) => make_err(e),
                                Ok(rendered) => {
                                    let rb_dir = std::path::Path::new("/var/lib/aegis/network_rollback");
                                    let _ = std::fs::create_dir_all(rb_dir);
                                    let ifd_dir = std::path::Path::new("/etc/network/interfaces.d");
                                    let _ = std::fs::create_dir_all(ifd_dir);
                                    let cfg_path = ifd_dir.join(format!("aegis-{}.cfg", cfg.name));
                                    let bak_path = rb_dir.join(format!("aegis-{}.cfg.bak", cfg.name));
                                    let prev_exists = cfg_path.exists();
                                    if prev_exists {
                                        let _ = std::fs::copy(&cfg_path, &bak_path);
                                    } else {
                                        let _ = std::fs::remove_file(&bak_path);
                                    }
                                    let meta = obj(vec![
                                        ("interface", Value::String(cfg.name.clone())),
                                        ("prev_exists", Value::Bool(prev_exists)),
                                        ("timestamp", Value::Number(aegis::auth::now_epoch() as f64)),
                                    ]);
                                    let _ = aegis::store::atomic_write_file(&rb_dir.join("last.json"), meta.to_json_string().as_bytes(), Some(0o600));
                                    if let Ok(cur) = std::fs::read_to_string("/etc/network/interfaces") {
                                        if !cur.contains("interfaces.d") {
                                            let updated = format!("{cur}\nsource /etc/network/interfaces.d/*\n");
                                            let _ = aegis::store::atomic_write_file(std::path::Path::new("/etc/network/interfaces"), updated.as_bytes(), Some(0o644));
                                        }
                                    }
                                    if let Err(e) = aegis::store::atomic_write_file(&cfg_path, rendered.as_bytes(), Some(0o644)) {
                                        make_err(format!("failed to write {}: {e}", cfg_path.display()))
                                    } else {
                                        let apply_res: Result<(), String> = (|| {
                                            if !cfg.enabled {
                                                let o = std::process::Command::new("/usr/sbin/ip").args(["link", "set", "dev", &cfg.name, "down"]).output().map_err(|e| format!("{e}"))?;
                                                if !o.status.success() {
                                                    return Err(String::from_utf8_lossy(&o.stderr).trim().to_string());
                                                }
                                                return Ok(());
                                            }
                                            let o = std::process::Command::new("/usr/sbin/ip").args(["link", "set", "dev", &cfg.name, "mtu", &cfg.mtu.to_string(), "up"]).output().map_err(|e| format!("{e}"))?;
                                            if !o.status.success() {
                                                return Err(String::from_utf8_lossy(&o.stderr).trim().to_string());
                                            }
                                            match cfg.ipv4_mode.as_str() {
                                                "static" => {
                                                    let _ = std::process::Command::new("/usr/sbin/ip").args(["-4", "addr", "flush", "dev", &cfg.name]).output();
                                                    for cidr in &cfg.ipv4_addresses {
                                                        let oa = std::process::Command::new("/usr/sbin/ip").args(["addr", "add", cidr, "dev", &cfg.name]).output().map_err(|e| format!("{e}"))?;
                                                        if !oa.status.success() {
                                                            return Err(format!("ip addr add {cidr}: {}", String::from_utf8_lossy(&oa.stderr).trim()));
                                                        }
                                                    }
                                                    if !cfg.ipv4_gateway.is_empty() {
                                                        let og = std::process::Command::new("/usr/sbin/ip").args(["route", "replace", "default", "via", &cfg.ipv4_gateway, "dev", &cfg.name, "metric", &cfg.ipv4_metric.to_string()]).output().map_err(|e| format!("{e}"))?;
                                                        if !og.status.success() {
                                                            return Err(format!("ip route default: {}", String::from_utf8_lossy(&og.stderr).trim()));
                                                        }
                                                    }
                                                }
                                                "disabled" => {
                                                    let _ = std::process::Command::new("/usr/sbin/ip").args(["-4", "addr", "flush", "dev", &cfg.name]).output();
                                                }
                                                "dhcp" => {
                                                    let _ = std::process::Command::new("dhclient").args(["-1", "-nw", &cfg.name]).output();
                                                }
                                                _ => {}
                                            }
                                            match cfg.ipv6_mode.as_str() {
                                                "static" => {
                                                    for cidr6 in &cfg.ipv6_addresses {
                                                        let oa = std::process::Command::new("/usr/sbin/ip").args(["-6", "addr", "replace", cidr6, "dev", &cfg.name]).output().map_err(|e| format!("{e}"))?;
                                                        if !oa.status.success() {
                                                            return Err(format!("ip -6 addr {cidr6}: {}", String::from_utf8_lossy(&oa.stderr).trim()));
                                                        }
                                                    }
                                                    if !cfg.ipv6_gateway.is_empty() {
                                                        let _ = std::process::Command::new("/usr/sbin/ip").args(["-6", "route", "replace", "default", "via", &cfg.ipv6_gateway, "dev", &cfg.name, "metric", &cfg.ipv6_metric.to_string()]).output();
                                                    }
                                                }
                                                "disabled" => {
                                                    let _ = std::process::Command::new("/usr/sbin/ip").args(["-6", "addr", "flush", "scope", "global", "dev", &cfg.name]).output();
                                                }
                                                _ => {}
                                            }
                                            Ok(())
                                        })();
                                        match apply_res {
                                            Ok(()) => {
                                                st.audit.record(cid, "aegis-web", "ipc", "network_iface_apply", &cfg.name, "ok", &cfg.role);
                                                make_ok(obj(vec![
                                                    ("interface", Value::String(cfg.name)),
                                                    ("status", Value::String("applied".into())),
                                                    ("backend", Value::String(aegis::network::detect_network_backend().into())),
                                                    ("config_file", Value::String(cfg_path.display().to_string())),
                                                ]))
                                            }
                                            Err(e) => {
                                                if prev_exists {
                                                    let _ = std::fs::copy(&bak_path, &cfg_path);
                                                } else {
                                                    let _ = std::fs::remove_file(&cfg_path);
                                                }
                                                make_err(format!("interface apply failed (config rolled back): {e}"))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "network_route_apply" => {
                let action = req.get_str("action").unwrap_or("upsert").trim();
                let rt_val = req.get("route").unwrap_or(&req);
                match aegis::network::StaticRoute::from_json(rt_val) {
                    Err(e) => make_err(e),
                    Ok(rt) => {
                        let mut args: Vec<String> = Vec::new();
                        if rt.family == "ipv6" {
                            args.push("-6".into());
                        }
                        args.push("route".into());
                        if action == "delete" || !rt.enabled {
                            args.push("del".into());
                        } else {
                            args.push("replace".into());
                        }
                        args.push(rt.destination.clone());
                        if !rt.gateway.is_empty() {
                            args.push("via".into());
                            args.push(rt.gateway.clone());
                        }
                        if let Some(ref iface) = rt.interface {
                            args.push("dev".into());
                            args.push(iface.clone());
                        }
                        if action != "delete" && rt.enabled {
                            args.push("metric".into());
                            args.push(rt.metric.to_string());
                        }
                        if rt.table != "main" {
                            args.push("table".into());
                            args.push(rt.table.clone());
                        }
                        match std::process::Command::new("/usr/sbin/ip").args(&args).output() {
                            Ok(o) if o.status.success() || action == "delete" => {
                                st.audit.record(cid, "aegis-web", "ipc", "network_route_apply", &rt.destination, "ok", action);
                                make_ok(obj(vec![("route", rt.to_json()), ("action", Value::String(action.into()))]))
                            }
                            Ok(o) => make_err(format!("ip route failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                            Err(e) => make_err(format!("ip route spawn failed: {e}")),
                        }
                    }
                }
            }
            "network_multiwan_apply" => {
                let mode = req.get_str("mode").unwrap_or("failover").trim();
                let links = req.get("links").and_then(|v| v.as_array()).map(|a| a.to_vec()).unwrap_or_default();
                let mut healthy: Vec<(String, String, u64)> = Vec::new();
                for l in links {
                    if l.get_bool("healthy").unwrap_or(true) {
                        let iface = l.get_str("interface").unwrap_or("").trim().to_string();
                        let gw = l.get_str("gateway").unwrap_or("").trim().to_string();
                        let weight = l.get_u64("weight").unwrap_or(1).max(1);
                        if aegis::policy::validate_interface_name(&iface).is_ok() && gw.parse::<std::net::IpAddr>().is_ok() {
                            healthy.push((iface, gw, weight));
                        }
                    }
                }
                if healthy.is_empty() {
                    make_err("no healthy WAN links with valid interface and gateway")
                } else {
                    let mut args: Vec<String> = vec!["route".into(), "replace".into(), "default".into()];
                    if mode == "load_balance" && healthy.len() > 1 {
                        for (iface, gw, weight) in &healthy {
                            args.extend(["nexthop".into(), "via".into(), gw.clone(), "dev".into(), iface.clone(), "weight".into(), weight.to_string()]);
                        }
                    } else {
                        let (iface, gw, _) = &healthy[0];
                        args.extend(["via".into(), gw.clone(), "dev".into(), iface.clone()]);
                    }
                    match std::process::Command::new("/usr/sbin/ip").args(&args).output() {
                        Ok(o) if o.status.success() => {
                            st.audit.record(cid, "aegis-web", "ipc", "network_multiwan_apply", mode, "ok", "applied");
                            make_ok(obj(vec![("mode", Value::String(mode.into())), ("active_links", Value::Number(healthy.len() as f64))]))
                        }
                        Ok(o) => make_err(format!("multi-wan route failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                        Err(e) => make_err(format!("ip route spawn failed: {e}")),
                    }
                }
            }
            "network_rollback" => {
                let rb_dir = std::path::Path::new("/var/lib/aegis/network_rollback");
                let last_p = rb_dir.join("last.json");
                match std::fs::read_to_string(&last_p) {
                    Err(_) => make_err("no network rollback snapshot available"),
                    Ok(txt) => match aegis::json::parse(&txt) {
                        Err(_) => make_err("corrupt rollback metadata"),
                        Ok(meta) => {
                            let ifname = meta.get_str("interface").unwrap_or("").to_string();
                            let prev_exists = meta.get_bool("prev_exists").unwrap_or(false);
                            if aegis::policy::validate_interface_name(&ifname).is_err() {
                                make_err("invalid rollback interface")
                            } else {
                                let snap = meta.get("kernel_snapshot").and_then(KernelIfaceSnapshot::from_json);
                                match restore_kernel_iface(&ifname, snap.as_ref(), prev_exists) {
                                    Ok(()) => {
                                        st.audit.record(cid, "aegis-web", "ipc", "network_rollback", &ifname, "ok", "restored");
                                        make_ok(obj(vec![("interface", Value::String(ifname)), ("status", Value::String("rolled_back".into()))]))
                                    }
                                    Err(e) => {
                                        st.audit.record(cid, "aegis-web", "ipc", "network_rollback", &ifname, "err", &e);
                                        make_err(format!("network rollback failed: {e}"))
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "network_tx_apply" => {
                let cfg_val = req.get("config").unwrap_or(&req);
                let timeout_secs = req.get_u64("confirm_timeout_secs").unwrap_or(90).clamp(15, 300);
                match aegis::network::InterfaceConfig::from_json(cfg_val) {
                    Err(e) => make_err(e),
                    Ok(cfg) if cfg.name == "lo" => make_err("loopback interface cannot be modified"),
                    Ok(cfg) => {
                        if let Err(e) = cfg.validate(&[]) {
                            make_err(e)
                        } else {
                            (|| -> Value {
                            let rb_dir = std::path::Path::new("/var/lib/aegis/network_rollback");
                            let tx_p = rb_dir.join("tx.json");
                            if std::fs::read_to_string(&tx_p)
                                .ok()
                                .and_then(|s| aegis::json::parse(&s).ok())
                                .and_then(|v| v.get_str("status").map(|s| s == "awaiting_confirm"))
                                .unwrap_or(false)
                            {
                                return make_err("another network transaction is already awaiting confirmation");
                            }
                            let rendered = match aegis::network::render_ifupdown_iface(&cfg, &[]) {
                                Ok(r) if !r.trim().is_empty() => r,
                                Ok(_) => return make_err("rendered network configuration is empty"),
                                Err(e) => return make_err(format!("network render failed: {e}")),
                            };
                            if let Err(e) = std::fs::create_dir_all(rb_dir) {
                                return make_err(format!("rollback dir failed: {e}"));
                            }
                            let ifd_dir = std::path::Path::new("/etc/network/interfaces.d");
                            if let Err(e) = std::fs::create_dir_all(ifd_dir) {
                                return make_err(format!("interfaces.d dir failed: {e}"));
                            }
                            let cfg_path = ifd_dir.join(format!("aegis-{}.cfg", cfg.name));
                            let bak_path = rb_dir.join(format!("aegis-{}.cfg.bak", cfg.name));
                            let prev_exists = cfg_path.exists();
                            if prev_exists {
                                if let Err(e) = std::fs::copy(&cfg_path, &bak_path) {
                                    return make_err(format!("backup snapshot failed: {e}"));
                                }
                            } else {
                                let _ = std::fs::remove_file(&bak_path);
                            }
                            let now = aegis::auth::now_epoch();
                            let exp = now + timeout_secs;
                            let tx_id = format!("tx-{now}-{}", cfg.name);
                            let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_string();
                            let kernel_snap = match snapshot_kernel_iface(&cfg.name) {
                                Ok(s) => s,
                                Err(e) => return make_err(format!("pre-mutation kernel snapshot failed: {e}")),
                            };
                            let meta = obj(vec![
                                ("interface", Value::String(cfg.name.clone())),
                                ("prev_exists", Value::Bool(prev_exists)),
                                ("timestamp", Value::Number(now as f64)),
                                ("kernel_snapshot", kernel_snap.to_json()),
                            ]);
                            if let Err(e) = aegis::store::atomic_write_file(&rb_dir.join("last.json"), meta.to_json_string().as_bytes(), Some(0o600)) {
                                return make_err(format!("rollback metadata write failed: {e}"));
                            }
                            let tx_obj = obj(vec![
                                ("tx_id", Value::String(tx_id.clone())),
                                ("interface", Value::String(cfg.name.clone())),
                                ("status", Value::String("awaiting_confirm".into())),
                                ("started_at", Value::Number(now as f64)),
                                ("expires_at", Value::Number(exp as f64)),
                                ("confirm_timeout_secs", Value::Number(timeout_secs as f64)),
                                ("prev_exists", Value::Bool(prev_exists)),
                                ("boot_id", Value::String(boot_id)),
                                ("kernel_snapshot", kernel_snap.to_json()),
                            ]);
                            if let Err(e) = aegis::store::atomic_write_file(&tx_p, tx_obj.to_json_string().as_bytes(), Some(0o600)) {
                                return make_err(format!("tx journal write failed: {e}"));
                            }
                            if let Err(e) = aegis::store::atomic_write_file(&cfg_path, rendered.as_bytes(), Some(0o644)) {
                                execute_tx_rollback(&tx_id, &cfg.name, now, exp, timeout_secs, prev_exists, Some(&kernel_snap));
                                make_err(format!("write failed (rolled back): {e}"))
                            } else {
                                let run_ip = |args: &[&str]| -> Result<(), String> {
                                    match std::process::Command::new("/usr/sbin/ip").args(args).output() {
                                        Ok(o) if o.status.success() => Ok(()),
                                        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
                                        Err(e) => Err(e.to_string()),
                                    }
                                };
                                let state_arg = if cfg.enabled { "up" } else { "down" };
                                let mtu_arg = cfg.mtu.to_string();
                                let mut ip_err: Option<String> = run_ip(&["link", "set", "dev", &cfg.name, "mtu", &mtu_arg, state_arg]).err();
                                if ip_err.is_none() && cfg.enabled && cfg.ipv4_mode == "static" {
                                    if let Err(e) = run_ip(&["-4", "addr", "flush", "dev", &cfg.name]) {
                                        ip_err = Some(e);
                                    } else {
                                        for c in &cfg.ipv4_addresses {
                                            if let Err(e) = run_ip(&["addr", "add", c, "dev", &cfg.name]) {
                                                ip_err = Some(e);
                                                break;
                                            }
                                        }
                                    }
                                }
                                if let Some(e) = ip_err {
                                    execute_tx_rollback(&tx_id, &cfg.name, now, exp, timeout_secs, prev_exists, Some(&kernel_snap));
                                    st.audit.record(cid, "aegis-web", "ipc", "network_tx_apply", &cfg.name, "rollback", &e);
                                    make_err(format!("network command failed (rolled back): {e}"))
                                } else {
                                    spawn_tx_watchdog(tx_id, cfg.name.clone(), now, exp, timeout_secs, prev_exists, Some(kernel_snap));
                                    st.audit.record(cid, "aegis-web", "ipc", "network_tx_apply", &cfg.name, "ok", "awaiting_confirm");
                                    make_ok(tx_obj)
                                }
                            }
                            })()
                        }
                    }
                }
            }
            "network_tx_confirm" => {
                let tx_p = std::path::Path::new("/var/lib/aegis/network_rollback/tx.json");
                match std::fs::read_to_string(tx_p).ok().and_then(|s| aegis::json::parse(&s).ok()) {
                    None => make_err("no active network transaction"),
                    Some(cur) => {
                        let ifname = cur.get_str("interface").unwrap_or("").to_string();
                        let tx_id = cur.get_str("tx_id").unwrap_or("").to_string();
                        let confirmed = obj(vec![
                            ("tx_id", Value::String(tx_id)),
                            ("interface", Value::String(ifname.clone())),
                            ("status", Value::String("confirmed".into())),
                            ("confirmed_at", Value::Number(aegis::auth::now_epoch() as f64)),
                        ]);
                        let _ = aegis::store::atomic_write_file(tx_p, confirmed.to_json_string().as_bytes(), Some(0o600));
                        st.audit.record(cid, "aegis-web", "ipc", "network_tx_confirm", &ifname, "ok", "confirmed");
                        make_ok(confirmed)
                    }
                }
            }
            "network_tx_status" => {
                let tx_p = std::path::Path::new("/var/lib/aegis/network_rollback/tx.json");
                match std::fs::read_to_string(tx_p).ok().and_then(|s| aegis::json::parse(&s).ok()) {
                    None => make_ok(obj(vec![("status", Value::String("idle".into()))])),
                    Some(cur) => {
                        let now = aegis::auth::now_epoch();
                        let exp = cur.get_u64("expires_at").unwrap_or(0);
                        let rem = exp.saturating_sub(now);
                        make_ok(obj(vec![
                            ("tx_id", Value::String(cur.get_str("tx_id").unwrap_or("").into())),
                            ("interface", Value::String(cur.get_str("interface").unwrap_or("").into())),
                            ("status", Value::String(cur.get_str("status").unwrap_or("idle").into())),
                            ("remaining_secs", Value::Number(rem as f64)),
                        ]))
                    }
                }
            }
            "network_vip_apply" => {
                let action = req.get_str("action").unwrap_or("upsert").trim();
                let vip_val = req.get("vip").unwrap_or(&req);
                match aegis::network::VirtualIpConfig::from_json(vip_val) {
                    Err(e) => make_err(e),
                    Ok(v) => {
                        let mut args: Vec<String> = Vec::new();
                        if v.family == "ipv6" { args.push("-6".into()); }
                        args.push("addr".into());
                        args.push(if action == "delete" || !v.enabled { "del".into() } else { "replace".into() });
                        args.push(v.cidr.clone());
                        args.push("dev".into());
                        args.push(v.interface.clone());
                        if !v.label.is_empty() && action != "delete" && v.family == "ipv4" {
                            args.push("label".into());
                            args.push(format!("{}:{}", v.interface, v.label));
                        }
                        match std::process::Command::new("/usr/sbin/ip").args(&args).output() {
                            Ok(o) if o.status.success() || action == "delete" => {
                                st.audit.record(cid, "aegis-web", "ipc", "network_vip_apply", &v.cidr, "ok", action);
                                make_ok(obj(vec![("vip", v.to_json()), ("action", Value::String(action.into()))]))
                            }
                            Ok(o) => make_err(format!("ip addr failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                            Err(e) => make_err(format!("ip spawn failed: {e}")),
                        }
                    }
                }
            }
            "network_pbr_apply" => {
                let action = req.get_str("action").unwrap_or("upsert").trim();
                let pbr_val = req.get("rule").unwrap_or(&req);
                match aegis::network::PbrRuleConfig::from_json(pbr_val) {
                    Err(e) => make_err(e),
                    Ok(r) => {
                        let mut args: Vec<String> = vec!["rule".into(), if action == "delete" || !r.enabled { "del".into() } else { "add".into() }];
                        if !r.src.is_empty() { args.extend(["from".into(), r.src.clone()]); }
                        if !r.dst.is_empty() { args.extend(["to".into(), r.dst.clone()]); }
                        if !r.iif.is_empty() { args.extend(["iif".into(), r.iif.clone()]); }
                        args.extend(["table".into(), r.table.to_string(), "priority".into(), r.priority.to_string()]);
                        if action != "delete" && r.enabled && !r.gateway.is_empty() {
                            let mut r_args = vec!["route".into(), "replace".into(), "default".into(), "via".into(), r.gateway.clone()];
                            if !r.interface.is_empty() { r_args.extend(["dev".into(), r.interface.clone()]); }
                            r_args.extend(["table".into(), r.table.to_string()]);
                            let _ = std::process::Command::new("/usr/sbin/ip").args(&r_args).output();
                        }
                        match std::process::Command::new("/usr/sbin/ip").args(&args).output() {
                            Ok(o) if o.status.success() || action == "delete" => {
                                st.audit.record(cid, "aegis-web", "ipc", "network_pbr_apply", &r.id, "ok", action);
                                make_ok(obj(vec![("rule", r.to_json()), ("action", Value::String(action.into()))]))
                            }
                            Ok(o) => make_err(format!("ip rule failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                            Err(e) => make_err(format!("ip rule spawn failed: {e}")),
                        }
                    }
                }
            }
            "network_frr_apply" => {
                match aegis::network::DynamicRoutingConfig::from_json(req.get("config").unwrap_or(&req)) {
                    Err(e) => make_err(e),
                    Ok(cfg) => {
                        let rendered = cfg.render_frr_conf();
                        if std::path::Path::new("/etc/frr").exists() {
                            let _ = aegis::store::atomic_write_file(std::path::Path::new("/etc/frr/frr.conf"), rendered.as_bytes(), Some(0o640));
                            if cfg.enabled {
                                let _ = std::process::Command::new("systemctl").args(["restart", "frr"]).output();
                            } else {
                                let _ = std::process::Command::new("systemctl").args(["stop", "frr"]).output();
                            }
                        }
                        st.audit.record(cid, "aegis-web", "ipc", "network_frr_apply", "frr", "ok", if cfg.enabled { "enabled" } else { "disabled" });
                        make_ok(obj(vec![("config", cfg.to_json()), ("rendered", Value::String(rendered))]))
                    }
                }
            }
            "apt_ctl" => {
                const ALLOW_PKGS: &[&str] = &[
                    "mtr-tiny", "vnstat", "lldpd", "tcpdump", "iperf3", "bind9-dnsutils",
                    "wireguard-tools", "suricata", "chrony", "unbound", "dnsmasq-base", "dnsmasq",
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct KernelIfaceSnapshot {
    mtu: u32,
    up: bool,
    ipv4: Vec<String>,
    ipv6: Vec<String>,
}

impl KernelIfaceSnapshot {
    fn to_json(&self) -> Value {
        obj(vec![
            ("mtu", Value::Number(self.mtu as f64)),
            ("up", Value::Bool(self.up)),
            ("ipv4", Value::Array(self.ipv4.iter().cloned().map(Value::String).collect())),
            ("ipv6", Value::Array(self.ipv6.iter().cloned().map(Value::String).collect())),
        ])
    }

    fn from_json(v: &Value) -> Option<Self> {
        let mtu = v.get_u64("mtu").unwrap_or(1500) as u32;
        let up = v.get_bool("up").unwrap_or(true);
        let ipv4 = v
            .get("ipv4")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let ipv6 = v
            .get("ipv6")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        Some(Self { mtu, up, ipv4, ipv6 })
    }
}

fn parse_ip_j_addrs(raw: &str) -> Vec<String> {
    let Ok(Value::Array(ifaces)) = aegis::json::parse(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        if let Some(Value::Array(addrs)) = iface.get("addr_info") {
            for a in addrs {
                if let (Some(local), Some(prefix)) = (a.get_str("local"), a.get_u64("prefixlen")) {
                    out.push(format!("{local}/{prefix}"));
                }
            }
        }
    }
    out
}

fn parse_ip_j_link(raw: &str) -> Option<(u32, bool)> {
    let Ok(Value::Array(ifaces)) = aegis::json::parse(raw) else {
        return None;
    };
    let first = ifaces.first()?;
    let mtu = first.get_u64("mtu").unwrap_or(1500) as u32;
    let up = first
        .get("flags")
        .and_then(Value::as_array)
        .map(|f| f.iter().any(|x| x.as_str() == Some("UP")))
        .unwrap_or(false);
    Some((mtu, up))
}

fn snapshot_kernel_iface(ifname: &str) -> Result<KernelIfaceSnapshot, String> {
    let link_out = std::process::Command::new("/usr/sbin/ip")
        .args(["-j", "link", "show", "dev", ifname])
        .output()
        .map_err(|e| format!("ip link show failed: {e}"))?;
    if !link_out.status.success() {
        return Err(format!("interface '{ifname}' not found: {}", String::from_utf8_lossy(&link_out.stderr).trim()));
    }
    let (mtu, up) = parse_ip_j_link(&String::from_utf8_lossy(&link_out.stdout))
        .ok_or_else(|| format!("unable to parse link state for '{ifname}'"))?;
    let v4_out = std::process::Command::new("/usr/sbin/ip")
        .args(["-j", "-4", "addr", "show", "dev", ifname])
        .output()
        .map_err(|e| format!("ip -4 addr show failed: {e}"))?;
    let ipv4 = if v4_out.status.success() {
        parse_ip_j_addrs(&String::from_utf8_lossy(&v4_out.stdout))
    } else {
        Vec::new()
    };
    let v6_out = std::process::Command::new("/usr/sbin/ip")
        .args(["-j", "-6", "addr", "show", "dev", ifname, "scope", "global"])
        .output()
        .map_err(|e| format!("ip -6 addr show failed: {e}"))?;
    let ipv6 = if v6_out.status.success() {
        parse_ip_j_addrs(&String::from_utf8_lossy(&v6_out.stdout))
    } else {
        Vec::new()
    };
    Ok(KernelIfaceSnapshot { mtu, up, ipv4, ipv6 })
}

fn run_ip_checked(args: &[&str]) -> Result<(), String> {
    let o = std::process::Command::new("/usr/sbin/ip")
        .args(args)
        .output()
        .map_err(|e| format!("ip {:?} spawn failed: {e}", args))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!("ip {:?} failed: {}", args, String::from_utf8_lossy(&o.stderr).trim()))
    }
}

fn restore_kernel_iface(
    ifname: &str,
    snap: Option<&KernelIfaceSnapshot>,
    prev_exists: bool,
) -> Result<(), String> {
    let cp = std::path::Path::new("/etc/network/interfaces.d").join(format!("aegis-{ifname}.cfg"));
    let bp = std::path::Path::new("/var/lib/aegis/network_rollback").join(format!("aegis-{ifname}.cfg.bak"));
    if prev_exists && bp.exists() {
        std::fs::copy(&bp, &cp).map_err(|e| format!("failed to restore backup config: {e}"))?;
        let _ = std::process::Command::new("ifdown").arg(ifname).output();
        let _ = std::process::Command::new("ifup").arg(ifname).output();
    } else if cp.exists() {
        std::fs::remove_file(&cp).map_err(|e| format!("failed to remove temporary config: {e}"))?;
    }

    if let Some(s) = snap {
        let state_arg = if s.up { "up" } else { "down" };
        let mtu_arg = s.mtu.to_string();
        run_ip_checked(&["link", "set", "dev", ifname, "mtu", &mtu_arg, state_arg])?;
        run_ip_checked(&["-4", "addr", "flush", "dev", ifname])?;
        for cidr in &s.ipv4 {
            run_ip_checked(&["addr", "add", cidr, "dev", ifname])?;
        }
        run_ip_checked(&["-6", "addr", "flush", "dev", ifname, "scope", "global"])?;
        for cidr in &s.ipv6 {
            run_ip_checked(&["-6", "addr", "add", cidr, "dev", ifname])?;
        }
        // Verify actual post-rollback kernel state matches snapshot
        let after = snapshot_kernel_iface(ifname)?;
        if after.mtu != s.mtu {
            return Err(format!("post-rollback MTU mismatch: expected {}, got {}", s.mtu, after.mtu));
        }
        for cidr in &s.ipv4 {
            if !after.ipv4.contains(cidr) {
                return Err(format!("post-rollback IPv4 {cidr} missing on {ifname}"));
            }
        }
    } else if !prev_exists {
        run_ip_checked(&["-4", "addr", "flush", "dev", ifname])?;
    }
    Ok(())
}

fn execute_tx_rollback(
    tx_id: &str,
    ifname: &str,
    now: u64,
    exp: u64,
    timeout_secs: u64,
    prev_exists: bool,
    snap: Option<&KernelIfaceSnapshot>,
) {
    let res = restore_kernel_iface(ifname, snap, prev_exists);
    let (status, err_msg) = match res {
        Ok(()) => ("rolled_back", None),
        Err(e) => ("rollback_failed", Some(e)),
    };
    let mut fields = vec![
        ("tx_id", Value::String(tx_id.into())),
        ("interface", Value::String(ifname.into())),
        ("status", Value::String(status.into())),
        ("started_at", Value::Number(now as f64)),
        ("expires_at", Value::Number(exp as f64)),
        ("confirm_timeout_secs", Value::Number(timeout_secs as f64)),
    ];
    if let Some(e) = err_msg {
        eprintln!("aegis-fw-agent: network tx {tx_id} rollback failed on {ifname}: {e}");
        fields.push(("error", Value::String(e)));
    }
    let rb = obj(fields);
    let _ = aegis::store::atomic_write_file(
        std::path::Path::new("/var/lib/aegis/network_rollback/tx.json"),
        rb.to_json_string().as_bytes(),
        Some(0o600),
    );
}

fn spawn_tx_watchdog(
    tx_id: String,
    ifname: String,
    started_at: u64,
    exp: u64,
    timeout_secs: u64,
    prev_exists: bool,
    snap: Option<KernelIfaceSnapshot>,
) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            let Ok(raw) = std::fs::read_to_string("/var/lib/aegis/network_rollback/tx.json") else { break; };
            let Ok(cur) = aegis::json::parse(&raw) else { break; };
            if cur.get_str("tx_id") != Some(tx_id.as_str()) { break; }
            if cur.get_str("status") != Some("awaiting_confirm") { break; }
            if aegis::auth::now_epoch() >= exp {
                execute_tx_rollback(&tx_id, &ifname, started_at, exp, timeout_secs, prev_exists, snap.as_ref());
                break;
            }
        }
    });
}

fn resume_or_rollback_tx(is_restore: bool) {
    let Ok(raw) = std::fs::read_to_string("/var/lib/aegis/network_rollback/tx.json") else { return; };
    let Ok(cur) = aegis::json::parse(&raw) else { return; };
    if cur.get_str("status") != Some("awaiting_confirm") { return; }
    let tx_id = cur.get_str("tx_id").unwrap_or("").to_string();
    let ifname = cur.get_str("interface").unwrap_or("").to_string();
    if aegis::policy::validate_interface_name(&ifname).is_err() { return; }
    let started_at = cur.get_u64("started_at").unwrap_or(0);
    let exp = cur.get_u64("expires_at").unwrap_or(0);
    let timeout_secs = cur.get_u64("confirm_timeout_secs").unwrap_or(90);
    let prev_exists = cur.get_bool("prev_exists").unwrap_or(false);
    let snap = cur.get("kernel_snapshot").and_then(KernelIfaceSnapshot::from_json);
    let cur_boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_string();
    let tx_boot = cur.get_str("boot_id").unwrap_or("");
    let rebooted = !tx_boot.is_empty() && !cur_boot.is_empty() && tx_boot != cur_boot;
    if rebooted || aegis::auth::now_epoch() >= exp {
        eprintln!("aegis-fw-agent: rolling back unconfirmed network tx {tx_id} on {ifname} (rebooted={rebooted})");
        execute_tx_rollback(&tx_id, &ifname, started_at, exp, timeout_secs, prev_exists, snap.as_ref());
    } else if !is_restore {
        eprintln!("aegis-fw-agent: resuming network tx watchdog {tx_id} on {ifname}");
        spawn_tx_watchdog(tx_id, ifname, started_at, exp, timeout_secs, prev_exists, snap);
    }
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

    if args.get(1).map(String::as_str) == Some("stage-initial-policy") {
        let path = args.get(2).ok_or_else(|| std::io::Error::other("missing initial config path"))?;
        let raw = fs::read_to_string(path)?;
        let cfg = json::parse(&raw).map_err(std::io::Error::other)?;
        let policy = FirewallPolicy::from_json(cfg.get("policy").ok_or_else(||std::io::Error::other("missing initial policy"))?).map_err(std::io::Error::other)?;
        FirewallEngine::new(&state_dir, &table_name).stage_initial(&policy).map_err(std::io::Error::other)?;
        println!("AEGIS initial firewall staged; no kernel changes");
        return Ok(());
    }

    if args.get(1).map(String::as_str) == Some("restore") {
        resume_or_rollback_tx(true);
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
    resume_or_rollback_tx(false);

    let shared = Arc::new(Mutex::new(AgentState {
        engine: FirewallEngine::new(state_dir, table_name),
        audit: AuditLog::new(audit_path, 5000),
        apply_enabled,
        dns_ai_state: Value::Null,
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

    if apply_enabled {
        thread::spawn(move || loop {
            let cfg=aegis::dns_shield::load_config();
            if aegis::dns_shield::native_unbound() {
                let _=aegis::dns_shield::refresh_enabled_feeds(&cfg,false);
            }
            thread::sleep(Duration::from_secs(30));
        });
    }

    // Local intelligence runs independently of the web UI and external providers.
    // The global AI mode gates all temporary DNS containment.
    if apply_enabled {
        let dns=Arc::clone(&shared);
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_secs(30));
                if !aegis::dns_shield::native_unbound() {continue;}
                let stats=aegis::dns_shield::collect_live_stats();
                if let Ok(mut st)=dns.lock() {
                    let cfg=aegis::dns_shield::load_config();
                    let mode=aegis::dns_shield::load_ai_mode();
                    let next=aegis::dns_shield::autonomous_cycle(&cfg,mode,&stats,&st.dns_ai_state,aegis::auth::now_epoch());
                    let effective=aegis::dns_shield::with_ai_rules(&cfg,&next);
                    match apply_native_dns_policy(&effective) {
                        Ok(info)=>{
                            if info.get_str("status")!=Some("unchanged_and_running") {st.audit.record("dns-ai","aegis-intelligence","system","dns_policy_reconcile","unbound","ok","validated local DNS policy");}
                            let old=st.dns_ai_state.get("rules").and_then(Value::as_array).unwrap_or(&[]);
                            let new=next.get("rules").and_then(Value::as_array).unwrap_or(&[]);
                            for r in new {
                                let d=r.get_str("domain").unwrap_or("");
                                if !old.iter().any(|o|o.get_str("domain")==Some(d)) {
                                    st.audit.record("dns-ai","aegis-intelligence","system","dns_contain",d,"ok",&format!("temporary rule expires at {}; evidence: {}",r.get_u64("expires_at").unwrap_or(0),r.get("evidence").map(Value::to_json_string).unwrap_or_default()));
                                }
                            }
                            for r in old {
                                let d=r.get_str("domain").unwrap_or("");
                                if !new.iter().any(|o|o.get_str("domain")==Some(d)) {
                                    st.audit.record("dns-ai","aegis-intelligence","system","dns_release",d,"ok","expired or no longer authorized");
                                }
                            }
                            st.dns_ai_state=next;
                            if let Err(e)=publish_dns_ai_state(&st.dns_ai_state) {eprintln!("DNS AI state publication failed: {e}");}
                        }
                        Err(e)=>{
                            st.audit.record("dns-ai","aegis-intelligence","system","dns_policy_reconcile","unbound","failed",&e);
                            let mut report=next.as_object().cloned().unwrap_or_default();
                            report.insert("error".into(),Value::String(e));
                            report.insert("rules".into(),st.dns_ai_state.get("rules").cloned().unwrap_or(Value::Array(vec![])));
                            let _=publish_dns_ai_state(&Value::Object(report));
                        }
                    }
                }
            }
        });
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_j_link_and_addrs_and_roundtrips_snapshot() {
        let link_json = r#"[{"ifname":"dummy0","mtu":1420,"flags":["BROADCAST","NOARP","UP","LOWER_UP"]}]"#;
        let addr_json = r#"[{"ifname":"dummy0","addr_info":[{"family":"inet","local":"192.0.2.222","prefixlen":32}]}]"#;
        assert_eq!(parse_ip_j_link(link_json), Some((1420, true)));
        assert_eq!(parse_ip_j_addrs(addr_json), vec!["192.0.2.222/32".to_string()]);
        let snap = KernelIfaceSnapshot {
            mtu: 1420,
            up: true,
            ipv4: vec!["192.0.2.222/32".into()],
            ipv6: vec![],
        };
        let rt = KernelIfaceSnapshot::from_json(&snap.to_json()).unwrap();
        assert_eq!(rt, snap);
    }
}
