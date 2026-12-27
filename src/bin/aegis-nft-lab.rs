//! Experimental nftables lab runner restricted strictly to non-initial network namespaces.
//! Supports legacy one-shot mode AND transactional apply/confirm/rollback verification.
#![forbid(unsafe_code)]

use aegis::{
    firewall::FirewallEngine,
    nft::render_input_rule,
    policy::{Action, ChainDirection, FirewallPolicy, L4Proto, PolicyRule, Protocol, Rule},
};
use std::{
    env, fs,
    io::{self, Write},
    os::unix::fs::MetadataExt,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

fn nft(batch: &str, check: bool) -> io::Result<()> {
    let mut command = Command::new("/usr/sbin/nft");
    if check {
        command.arg("--check");
    }
    let mut child = command.args(["-f", "-"]).stdin(Stdio::piped()).spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("nft stdin unavailable"))?
        .write_all(batch.as_bytes())?;
    if child.wait()?.success() {
        Ok(())
    } else {
        Err(io::Error::other("nft rejected transaction"))
    }
}

fn ensure_isolated_namespace() -> Result<(), Box<dyn std::error::Error>> {
    if env::var("AEGIS_LAB_ONLY").as_deref() != Ok("1") {
        return Err("requires AEGIS_LAB_ONLY=1 in a disposable network namespace".into());
    }
    let own = fs::metadata("/proc/self/ns/net")?;
    let init = fs::metadata("/proc/1/ns/net")?;
    if own.ino() == init.ino() && own.dev() == init.dev() {
        return Err("refusing to alter the initial network namespace".into());
    }
    Ok(())
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    ensure_isolated_namespace()?;
    let args: Vec<_> = env::args().collect();

    if args.get(1).map(String::as_str) == Some("rollback-test") {
        let state_dir = args
            .get(2)
            .map(String::as_str)
            .unwrap_or("/tmp/aegis-fw-lab-state");
        let _ = fs::remove_dir_all(state_dir);
        let engine = FirewallEngine::new(state_dir, "aegis_tx_lab");

        // 1. Apply baseline policy allowing TCP 18081 & UDP 18091.
        let baseline = FirewallPolicy {
            version: 1,
            anti_spoofing: true,
            default_input: Action::Allow,
            default_output: Action::Allow,
            default_forward: Action::Drop,
            wan_interface: Some("wan0".into()),
            rules: vec![
                PolicyRule {
                    id: "allow-tcp-18081".into(),
                    enabled: true,
                    direction: ChainDirection::Forward,
                    action: Action::Allow,
                    protocol: L4Proto::Tcp,
                    in_interface: Some("lan0".into()),
                    out_interface: None,
                    zone: None,
                    src: None,
                    dst: None,
                    dport_start: Some(18081),
                    dport_end: Some(18081),
                    rate_limit: None,
                    log: false,
                    comment: None,
                },
                PolicyRule {
                    id: "allow-udp-18091".into(),
                    enabled: true,
                    direction: ChainDirection::Forward,
                    action: Action::Allow,
                    protocol: L4Proto::Udp,
                    in_interface: Some("lan0".into()),
                    out_interface: None,
                    zone: None,
                    src: None,
                    dst: None,
                    dport_start: Some(18091),
                    dport_end: Some(18091),
                    rate_limit: None,
                    log: false,
                    comment: None,
                },
            ],
            nat_rules: Vec::new(),
        };
        let p1 = engine.apply_with_rollback(&baseline, 10)?;
        engine.confirm(&p1.token)?;
        let _ = engine.verify_kernel_table()?;

        // 2. Apply broken restrictive policy with 2s deadline and DO NOT confirm -> auto-rollback!
        let restrictive = FirewallPolicy {
            version: 2,
            default_forward: Action::Drop,
            rules: Vec::new(),
            ..baseline.clone()
        };
        let _p2 = engine.apply_with_rollback(&restrictive, 2)?;
        thread::sleep(Duration::from_secs(3));
        let rolled = engine.rollback_if_expired()?;
        if !rolled {
            return Err("expected automatic rollback after confirmation deadline".into());
        }
        let after = engine.verify_kernel_table()?;
        if !after.contains("18081") || !after.contains("18091") {
            return Err("baseline rules were not restored by automatic rollback".into());
        }

        // 3. Test manual rollback.
        let _p3 = engine.apply_with_rollback(&restrictive, 30)?;
        engine.rollback_now()?;
        let after_manual = engine.verify_kernel_table()?;
        if !after_manual.contains("18081") {
            return Err("baseline rules were not restored by manual rollback".into());
        }

        // 4. Test persisted restore.
        engine.restore_persisted()?;

        // 5. Verify lock contention rejects parallel transactions.
        let _guard = engine.acquire_lock()?;
        if engine.acquire_lock().is_ok() {
            return Err("concurrent lock should have been rejected".into());
        }
        println!("PASS: transactional apply, confirm, timed auto-rollback, manual rollback, persist restore, lock contention");
        return Ok(());
    }

    // Legacy one-shot mode used by nft-smoke.sh.
    if args.len() != 4 {
        return Err("usage: aegis-nft-lab INTERFACE tcp|udp PORT | rollback-test [STATE_DIR]".into());
    }
    let protocol = match args[2].as_str() {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        _ => return Err("unsupported protocol".into()),
    };
    let rule = Rule {
        action: Action::Allow,
        protocol,
        destination_port: args[3].parse()?,
        interface: args[1].clone(),
    };
    let fragment = render_input_rule(&rule).map_err(|e| format!("invalid rule: {e:?}"))?;
    let batch = format!(
        "create table inet aegis_lab\nadd chain inet aegis_lab forward {{ type filter hook forward priority 0; policy drop; }}\nadd rule inet aegis_lab forward ct state established,related accept\nadd rule inet aegis_lab forward {fragment}\n"
    );
    if Command::new("/usr/sbin/nft")
        .args(["list", "table", "inet", "aegis_lab"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success()
    {
        return Err("aegis_lab table already exists; refusing to alter it".into());
    }
    nft(&batch, true)?;
    nft(&batch, false)?;
    println!("experimental nftables policy applied in isolated namespace");
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("aegis-nft-lab: {e}");
        std::process::exit(1);
    }
}
