//! AEGIS Restricted Package Management Daemon (`aegis-pkg`).
//! Enforces three strictly separated privileged execution paths:
//! 1. `update_ctl`: AGP/AUP native AEGIS platform updates (`aegis-updater`)
//! 2. `apt_ctl`: Signed Debian APT packages (explicit allowlisted package names only)
//! 3. `kernel_ctl`: Trusted Kernel Manager verification & recovery protection
#![forbid(unsafe_code)]

use aegis::audit::AuditLog;
use aegis::ipc::{
    is_valid_deb_pkg_name, make_err_code, make_ok, parse_pkg_ipc_request, AptCtlAction,
    KernelCtlAction, PkgIpcRequest, RepoCtlAction, UpdateCtlAction, APT_ALLOW_PKGS,
};
use aegis::json::{self, obj, Value};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

fn handle_update_ctl(
    action: UpdateCtlAction,
    bundle_path: Option<String>,
    dependencies: Vec<String>,
    cid: &str,
    audit: &Arc<Mutex<AuditLog>>,
) -> Value {
    // Explicitly validate & install any declared Debian dependencies first (separately from AGP)
    for dep in &dependencies {
        let out = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["install", "-y", "--no-install-recommends", dep])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                if let Ok(a) = audit.lock() {
                    a.record(cid, "aegis-web", "pkg-ipc", "update_dep_apt", dep, "ok", "installed");
                }
            }
            Ok(o) => {
                return make_err_code(
                    "ERR_UPDATE_FAILED",
                    format!("dependency '{dep}' install failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
                );
            }
            Err(e) => return make_err_code("ERR_UPDATE_FAILED", format!("apt-get spawn failed: {e}")),
        }
    }

    match action {
        UpdateCtlAction::Install => {
            match Command::new("systemctl")
                .args(["start", "--no-block", "aegis-updater-apply.service"])
                .output()
            {
                Ok(o) if o.status.success() => {
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "update_install", "aegis-updater-apply", "started", "async");
                    }
                    make_ok(obj(vec![
                        ("started", Value::Bool(true)),
                        ("unit", Value::String("aegis-updater-apply.service".into())),
                    ]))
                }
                Ok(o) => make_err_code(
                    "ERR_UPDATE_FAILED",
                    format!("systemctl start failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
                ),
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("systemctl spawn failed: {e}")),
            }
        }
        UpdateCtlAction::Rollback => {
            match Command::new("/usr/local/bin/aegis-updater").arg("rollback").output() {
                Ok(o) if o.status.success() => {
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "update_rollback", "aegis-updater", "ok", "rolled back");
                    }
                    make_ok(obj(vec![
                        ("ok", Value::Bool(true)),
                        ("output", Value::String(String::from_utf8_lossy(&o.stdout).trim().into())),
                    ]))
                }
                Ok(o) => make_err_code(
                    "ERR_UPDATE_FAILED",
                    format!("rollback failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
                ),
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("aegis-updater spawn failed: {e}")),
            }
        }
        UpdateCtlAction::InstallOffline => {
            let bundle = bundle_path.unwrap_or_default();
            match Command::new("/usr/local/bin/aegis-updater")
                .args(["install-offline", &bundle])
                .output()
            {
                Ok(o) if o.status.success() => {
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "update_offline", &bundle, "ok", "installed");
                    }
                    make_ok(obj(vec![
                        ("ok", Value::Bool(true)),
                        ("output", Value::String(String::from_utf8_lossy(&o.stdout).trim().into())),
                    ]))
                }
                Ok(o) => make_err_code(
                    "ERR_UPDATE_FAILED",
                    format!("offline install failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
                ),
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("aegis-updater spawn failed: {e}")),
            }
        }
        UpdateCtlAction::SetChannel => {
            let ch = bundle_path.unwrap_or_default();
            let u = aegis::updater::Updater::default_system();
            let mut cfg = aegis::updater::UpdateConfig::load(&u.config_path);
            cfg.channel = ch.clone();
            match cfg.save(&u.config_path) {
                Ok(()) => {
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "update_channel", &ch, "ok", "channel changed");
                    }
                    make_ok(obj(vec![("channel", Value::String(ch))]))
                }
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("channel save failed: {e}")),
            }
        }
    }
}

fn check_apt_lock_free() -> Result<(), Value> {
    let out = Command::new("fuser")
        .args(["/var/lib/dpkg/lock-frontend", "/var/lib/apt/lists/lock"])
        .output();
    if let Ok(o) = out {
        if o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty() {
            return Err(make_err_code(
                "ERR_APT_LOCKED",
                "Another APT or dpkg process currently holds the package manager lock; retry shortly",
            ));
        }
    }
    Ok(())
}

fn handle_apt_ctl(
    action: AptCtlAction,
    package: Option<String>,
    mode: Option<String>,
    query: Option<String>,
    packages: Vec<String>,
    cid: &str,
    audit: &Arc<Mutex<AuditLog>>,
) -> Value {
    if action == AptCtlAction::List {
        let mut rows = Vec::new();
        for p in APT_ALLOW_PKGS {
            let q = Command::new("dpkg-query")
                .args(["-W", "-f=${Status}|${Version}", p])
                .output();
            let (installed, ver) = match q {
                Ok(o) if o.status.success() => {
                    let txt = String::from_utf8_lossy(&o.stdout);
                    let mut parts = txt.splitn(2, '|');
                    (
                        parts.next().unwrap_or("").contains("installed"),
                        parts.next().unwrap_or("").trim().to_string(),
                    )
                }
                _ => (false, String::new()),
            };
            rows.push(obj(vec![
                ("package", Value::String((*p).into())),
                ("installed", Value::Bool(installed)),
                ("version", Value::String(ver)),
            ]));
        }
        return make_ok(obj(vec![("packages", Value::Array(rows))]));
    }

    if action == AptCtlAction::Refresh {
        if let Err(e) = check_apt_lock_free() {
            return e;
        }
        return match Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["update"])
            .output()
        {
            Ok(o) if o.status.success() => {
                if let Ok(a) = audit.lock() {
                    a.record(cid, "aegis-web", "pkg-ipc", "apt_refresh", "apt", "ok", "refreshed indexes");
                }
                make_ok(obj(vec![
                    ("refreshed", Value::Bool(true)),
                    ("output", Value::String(String::from_utf8_lossy(&o.stdout).chars().take(4096).collect())),
                ]))
            }
            Ok(o) => make_err_code("ERR_UPDATE_FAILED", format!("apt-get update failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
            Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("apt-get spawn failed: {e}")),
        };
    }

    if action == AptCtlAction::Upgradable {
        let holds_raw = Command::new("apt-mark").arg("showhold").output().ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let holds: Vec<String> = holds_raw.lines().map(|l| l.trim().to_string()).filter(|s| !s.is_empty()).collect();
        let out = Command::new("apt")
            .args(["list", "--upgradable"])
            .output();
        let mut items = Vec::new();
        if let Ok(o) = out {
            let txt = String::from_utf8_lossy(&o.stdout);
            for line in txt.lines() {
                if line.starts_with("Listing") || !line.contains("[upgradable from:") {
                    continue;
                }
                let name = line.split('/').next().unwrap_or("").trim().to_string();
                let repo = line.split('/').nth(1).and_then(|s| s.split_whitespace().next()).unwrap_or("").to_string();
                let cand = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let arch = line.split_whitespace().nth(2).unwrap_or("").to_string();
                let cur = line.split("[upgradable from:").nth(1).map(|s| s.trim_end_matches(']').trim()).unwrap_or("").to_string();
                let is_sec = repo.contains("security");
                let held = holds.iter().any(|h| h == &name);
                items.push(obj(vec![
                    ("package", Value::String(name)),
                    ("installed_version", Value::String(cur)),
                    ("candidate_version", Value::String(cand)),
                    ("origin", Value::String(repo)),
                    ("arch", Value::String(arch)),
                    ("security", Value::Bool(is_sec)),
                    ("held", Value::Bool(held)),
                ]));
            }
        }
        return make_ok(obj(vec![
            ("upgradable", Value::Array(items)),
            ("held_packages", Value::Array(holds.into_iter().map(Value::String).collect())),
        ]));
    }

    if action == AptCtlAction::Search {
        let q = query.unwrap_or_default();
        return match Command::new("apt-cache").args(["search", "--", &q]).output() {
            Ok(o) => {
                let mut rows = Vec::new();
                for line in String::from_utf8_lossy(&o.stdout).lines().take(50) {
                    if let Some((name, desc)) = line.split_once(" - ") {
                        rows.push(obj(vec![
                            ("package", Value::String(name.trim().into())),
                            ("description", Value::String(desc.trim().into())),
                        ]));
                    }
                }
                make_ok(obj(vec![("results", Value::Array(rows))]))
            }
            Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("apt-cache search failed: {e}")),
        };
    }

    if matches!(action, AptCtlAction::Hold | AptCtlAction::Unhold) {
        let pkg = package.unwrap_or_default();
        let verb = if action == AptCtlAction::Hold { "hold" } else { "unhold" };
        return match Command::new("apt-mark").args([verb, &pkg]).output() {
            Ok(o) if o.status.success() => {
                if let Ok(a) = audit.lock() {
                    a.record(cid, "aegis-web", "pkg-ipc", "apt_mark", &pkg, "ok", verb);
                }
                make_ok(obj(vec![
                    ("package", Value::String(pkg)),
                    ("action", Value::String(verb.into())),
                    ("output", Value::String(String::from_utf8_lossy(&o.stdout).trim().into())),
                ]))
            }
            Ok(o) => make_err_code("ERR_UPDATE_FAILED", format!("apt-mark {verb} failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
            Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("apt-mark spawn failed: {e}")),
        };
    }

    if matches!(action, AptCtlAction::SimulateMode | AptCtlAction::DownloadOnly | AptCtlAction::UpgradeMode) {
        if action != AptCtlAction::SimulateMode {
            if let Err(e) = check_apt_lock_free() {
                return e;
            }
        }
        let m = mode.unwrap_or_else(|| "standard".into());
        let mut args: Vec<String> = Vec::new();
        if m == "full" {
            args.push("full-upgrade".into());
        } else if !packages.is_empty() && action != AptCtlAction::SimulateMode {
            args.push("install".into());
            args.push("--only-upgrade".into());
        } else {
            args.push("upgrade".into());
        }
        if action == AptCtlAction::SimulateMode {
            args.push("-s".into());
        } else if action == AptCtlAction::DownloadOnly {
            args.push("-d".into());
        }
        args.push("-y".into());
        if m == "security" {
            if Path::new("/etc/apt/sources.list.d/debian-security.sources").exists() {
                args.push("-o".into());
                args.push("Dir::Etc::sourcelist=/etc/apt/sources.list.d/debian-security.sources".into());
                args.push("-o".into());
                args.push("Dir::Etc::sourceparts=-".into());
            }
        }
        if !packages.is_empty() && action != AptCtlAction::SimulateMode && m != "full" {
            for p in &packages {
                args.push(p.clone());
            }
        }
        return match Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(&args)
            .output()
        {
            Ok(o) if o.status.success() => {
                if action != AptCtlAction::SimulateMode {
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "apt_upgrade_mode", &m, "ok", "executed");
                    }
                }
                make_ok(obj(vec![
                    ("mode", Value::String(m)),
                    ("simulated", Value::Bool(action == AptCtlAction::SimulateMode)),
                    ("download_only", Value::Bool(action == AptCtlAction::DownloadOnly)),
                    ("output", Value::String(String::from_utf8_lossy(&o.stdout).chars().take(8192).collect())),
                ]))
            }
            Ok(o) => make_err_code("ERR_UPDATE_FAILED", format!("apt-get {m} failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
            Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("apt-get spawn failed: {e}")),
        };
    }

    if action == AptCtlAction::History {
        let raw = fs::read_to_string("/var/log/apt/history.log").unwrap_or_default();
        let all_blocks: Vec<&str> = raw.split("\n\n").filter(|b| !b.trim().is_empty()).collect();
        let blocks: Vec<Value> = all_blocks
            .into_iter()
            .rev()
            .take(25)
            .map(|b| Value::String(b.trim().to_string()))
            .collect();
        return make_ok(obj(vec![("history", Value::Array(blocks))]));
    }

    let pkg = package.unwrap_or_default();
    match action {
        AptCtlAction::Simulate => {
            match Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["install", "-s", "-y", "--no-install-recommends", &pkg])
                .output()
            {
                Ok(o) => make_ok(obj(vec![
                    ("package", Value::String(pkg)),
                    ("action", Value::String("simulate".into())),
                    ("ok", Value::Bool(o.status.success())),
                    ("output", Value::String(String::from_utf8_lossy(&o.stdout).chars().take(4096).collect())),
                    ("stderr", Value::String(String::from_utf8_lossy(&o.stderr).chars().take(1024).collect())),
                ])),
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("apt-get simulate failed: {e}")),
            }
        }
        AptCtlAction::Install | AptCtlAction::Remove | AptCtlAction::Upgrade => {
            let act_str = match action {
                AptCtlAction::Remove => "remove",
                AptCtlAction::Upgrade => "upgrade",
                _ => "install",
            };
            let args: Vec<&str> = match action {
                AptCtlAction::Remove => vec!["remove", "-y", &pkg],
                _ => vec!["install", "-y", "--no-install-recommends", &pkg],
            };
            match Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(&args)
                .output()
            {
                Ok(o) if o.status.success() => {
                    let ver = Command::new("dpkg-query")
                        .args(["-W", "-f=${Version}", &pkg])
                        .output()
                        .ok()
                        .filter(|v| v.status.success())
                        .map(|v| String::from_utf8_lossy(&v.stdout).trim().to_string())
                        .unwrap_or_default();
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "apt_ctl", &pkg, "ok", act_str);
                    }
                    make_ok(obj(vec![
                        ("package", Value::String(pkg)),
                        ("action", Value::String(act_str.into())),
                        ("ok", Value::Bool(true)),
                        ("version", Value::String(ver)),
                        ("output", Value::String(String::from_utf8_lossy(&o.stdout).chars().take(4096).collect())),
                    ]))
                }
                Ok(o) => make_err_code(
                    "ERR_UPDATE_FAILED",
                    format!("apt-get {act_str} {pkg} failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
                ),
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("apt-get spawn failed: {e}")),
            }
        }
        AptCtlAction::List
        | AptCtlAction::Refresh
        | AptCtlAction::Upgradable
        | AptCtlAction::Search
        | AptCtlAction::Hold
        | AptCtlAction::Unhold
        | AptCtlAction::SimulateMode
        | AptCtlAction::DownloadOnly
        | AptCtlAction::UpgradeMode
        | AptCtlAction::History => unreachable!(),
    }
}

fn handle_kernel_ctl(
    action: KernelCtlAction,
    kernel_version: Option<String>,
    cid: &str,
    audit: &Arc<Mutex<AuditLog>>,
) -> Value {
    let running = Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    let target = kernel_version.unwrap_or_else(|| running.clone());
    match action {
        KernelCtlAction::Info => make_ok(obj(vec![
            ("running_kernel", Value::String(running)),
            ("grub_cfg_present", Value::Bool(Path::new("/boot/grub/grub.cfg").exists())),
        ])),
        KernelCtlAction::List => {
            let mut installed = Vec::new();
            if let Ok(rd) = fs::read_dir("/boot") {
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if let Some(ver) = name.strip_prefix("vmlinuz-") {
                        let initrd = Path::new("/boot").join(format!("initrd.img-{ver}")).exists();
                        installed.push(obj(vec![
                            ("version", Value::String(ver.into())),
                            ("running", Value::Bool(ver == running)),
                            ("initramfs_present", Value::Bool(initrd)),
                            ("package", Value::String(format!("linux-image-{ver}"))),
                        ]));
                    }
                }
            }
            let avail_raw = Command::new("apt-cache").args(["search", "^linux-image-amd64$|^linux-image-[0-9]"]).output().ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            let available: Vec<Value> = avail_raw
                .lines()
                .take(15)
                .filter_map(|l| l.split_once(" - ").map(|(p, d)| obj(vec![("package", Value::String(p.trim().into())), ("description", Value::String(d.trim().into()))])))
                .collect();
            make_ok(obj(vec![
                ("running_kernel", Value::String(running)),
                ("installed_kernels", Value::Array(installed)),
                ("available_kernels", Value::Array(available)),
                ("grub_cfg_present", Value::Bool(Path::new("/boot/grub/grub.cfg").exists())),
            ]))
        }
        KernelCtlAction::Install => {
            if let Err(e) = check_apt_lock_free() {
                return e;
            }
            match Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["install", "-y", &target])
                .output()
            {
                Ok(o) if o.status.success() => {
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "kernel_install", &target, "ok", "installed");
                    }
                    make_ok(obj(vec![
                        ("package", Value::String(target)),
                        ("installed", Value::Bool(true)),
                        ("reboot_required", Value::Bool(true)),
                        ("output", Value::String(String::from_utf8_lossy(&o.stdout).chars().take(4096).collect())),
                    ]))
                }
                Ok(o) => make_err_code("ERR_UPDATE_FAILED", format!("kernel install failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("apt-get spawn failed: {e}")),
            }
        }
        KernelCtlAction::Remove => {
            if target == format!("linux-image-{running}") || target == running {
                return make_err_code("ERR_RECOVERY_PROTECTED", "Refusing to remove the currently running kernel");
            }
            let installed_count = fs::read_dir("/boot")
                .ok()
                .map(|rd| rd.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("vmlinuz-")).count())
                .unwrap_or(0);
            if installed_count <= 2 {
                return make_err_code("ERR_RECOVERY_PROTECTED", "Refusing removal: at least 2 kernels (running + recovery) must be preserved");
            }
            if let Err(e) = check_apt_lock_free() {
                return e;
            }
            match Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["remove", "-y", &target])
                .output()
            {
                Ok(o) if o.status.success() => {
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "kernel_remove", &target, "ok", "removed");
                    }
                    make_ok(obj(vec![("package", Value::String(target)), ("removed", Value::Bool(true))]))
                }
                Ok(o) => make_err_code("ERR_UPDATE_FAILED", format!("kernel remove failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("apt-get spawn failed: {e}")),
            }
        }
        KernelCtlAction::VerifyBoot => {
            let initrd = Path::new("/boot").join(format!("initrd.img-{target}")).exists();
            let vmlinuz = Path::new("/boot").join(format!("vmlinuz-{target}")).exists();
            let grub = Path::new("/boot/grub/grub.cfg").exists();
            if let Ok(a) = audit.lock() {
                a.record(cid, "aegis-web", "pkg-ipc", "kernel_verify_boot", &target, "ok", "checked");
            }
            make_ok(obj(vec![
                ("kernel_version", Value::String(target)),
                ("initramfs_present", Value::Bool(initrd)),
                ("vmlinuz_present", Value::Bool(vmlinuz)),
                ("grub_present", Value::Bool(grub)),
            ]))
        }
        KernelCtlAction::ProtectRecovery => {
            let count = fs::read_dir("/boot")
                .ok()
                .map(|rd| {
                    rd.flatten()
                        .filter(|e| e.file_name().to_string_lossy().starts_with("vmlinuz-"))
                        .count()
                })
                .unwrap_or(0);
            if count == 0 {
                return make_err_code("ERR_INVALID_REQUEST", "no kernel image found in /boot");
            }
            make_ok(obj(vec![
                ("running_kernel", Value::String(running)),
                ("installed_kernels", Value::Number(count as f64)),
                ("recovery_protected", Value::Bool(true)),
            ]))
        }
    }
}

fn handle_repo_ctl(
    action: RepoCtlAction,
    file: Option<String>,
    enabled: Option<bool>,
    uri: Option<String>,
    suite: Option<String>,
    components: Option<String>,
    signed_by: Option<String>,
    cid: &str,
    audit: &Arc<Mutex<AuditLog>>,
) -> Value {
    let mut files = vec![PathBuf::from("/etc/apt/sources.list")];
    if let Ok(rd) = fs::read_dir("/etc/apt/sources.list.d") {
        for e in rd.flatten() {
            let p = e.path();
            if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                if ext == "list" || ext == "sources" {
                    files.push(p);
                }
            }
        }
    }
    match action {
        RepoCtlAction::List => {
            let mut repos = Vec::new();
            for f in files {
                let Ok(raw) = fs::read_to_string(&f) else { continue };
                let path_s = f.display().to_string();
                let is_deb822 = path_s.ends_with(".sources");
                if is_deb822 {
                    let mut cur_uri = String::new();
                    let mut cur_suites = String::new();
                    let mut cur_comp = String::new();
                    let mut cur_sig = String::new();
                    let mut cur_enabled = true;
                    for line in raw.lines() {
                        let t = line.trim();
                        if t.starts_with("URIs:") { cur_uri = t.trim_start_matches("URIs:").trim().into(); }
                        if t.starts_with("Suites:") { cur_suites = t.trim_start_matches("Suites:").trim().into(); }
                        if t.starts_with("Components:") { cur_comp = t.trim_start_matches("Components:").trim().into(); }
                        if t.starts_with("Signed-By:") { cur_sig = t.trim_start_matches("Signed-By:").trim().into(); }
                        if t.starts_with("Enabled:") { cur_enabled = !t.contains("no"); }
                    }
                    repos.push(obj(vec![
                        ("file", Value::String(path_s)),
                        ("format", Value::String("deb822".into())),
                        ("enabled", Value::Bool(cur_enabled)),
                        ("uri", Value::String(cur_uri)),
                        ("suites", Value::String(cur_suites)),
                        ("components", Value::String(cur_comp)),
                        ("signed_by", Value::String(cur_sig)),
                    ]));
                } else {
                    for line in raw.lines() {
                        let t = line.trim();
                        if t.is_empty() { continue; }
                        let en = !t.starts_with('#');
                        let body = t.trim_start_matches('#').trim();
                        if !body.starts_with("deb ") { continue; }
                        repos.push(obj(vec![
                            ("file", Value::String(path_s.clone())),
                            ("format", Value::String("one-line".into())),
                            ("enabled", Value::Bool(en)),
                            ("raw", Value::String(body.into())),
                        ]));
                    }
                }
            }
            make_ok(obj(vec![("repositories", Value::Array(repos))]))
        }
        RepoCtlAction::Toggle => {
            let f = file.unwrap_or_default();
            let en = enabled.unwrap_or(true);
            let p = Path::new(&f);
            let Ok(raw) = fs::read_to_string(p) else {
                return make_err_code("ERR_NOT_FOUND", "Repository file not found");
            };
            let new_raw = if f.ends_with(".sources") {
                if raw.contains("Enabled:") {
                    raw.lines()
                        .map(|l| if l.trim().starts_with("Enabled:") { if en { "Enabled: yes".to_string() } else { "Enabled: no".to_string() } } else { l.to_string() })
                        .collect::<Vec<_>>()
                        .join("\n")
                } else {
                    format!("{}\nEnabled: {}\n", raw.trim_end(), if en { "yes" } else { "no" })
                }
            } else {
                raw.lines()
                    .map(|l| {
                        let t = l.trim();
                        if t.contains("deb ") {
                            if en { t.trim_start_matches('#').trim().to_string() } else if !t.starts_with('#') { format!("# {t}") } else { l.to_string() }
                        } else {
                            l.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            if let Err(e) = fs::write(p, format!("{new_raw}\n")) {
                return make_err_code("ERR_UPDATE_FAILED", format!("failed to update repo file: {e}"));
            }
            if let Ok(a) = audit.lock() {
                a.record(cid, "aegis-web", "pkg-ipc", "repo_toggle", &f, "ok", if en { "enabled" } else { "disabled" });
            }
            make_ok(obj(vec![("file", Value::String(f)), ("enabled", Value::Bool(en))]))
        }
        RepoCtlAction::Add => {
            let u = uri.unwrap_or_default();
            let s = suite.unwrap_or_default();
            let comp = components.unwrap_or_else(|| "main".into());
            let sig = signed_by.unwrap_or_default();
            let slug: String = u.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).take(32).collect();
            let out_path = PathBuf::from(format!("/etc/apt/sources.list.d/aegis-{slug}.sources"));
            let content = format!(
                "Types: deb\nURIs: {u}\nSuites: {s}\nComponents: {comp}\nSigned-By: {sig}\nEnabled: yes\n"
            );
            if let Err(e) = fs::write(&out_path, content) {
                return make_err_code("ERR_UPDATE_FAILED", format!("failed to write repo file: {e}"));
            }
            if let Ok(a) = audit.lock() {
                a.record(cid, "aegis-web", "pkg-ipc", "repo_add", &u, "ok", &out_path.display().to_string());
            }
            make_ok(obj(vec![("file", Value::String(out_path.display().to_string())), ("added", Value::Bool(true))]))
        }
    }
}

fn handle_req(stream: UnixStream, audit: Arc<Mutex<AuditLog>>) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return;
    }
    let mut writer = stream;
    let resp = match json::parse(line.trim()) {
        Err(e) => make_err_code("ERR_INVALID_REQUEST", format!("invalid JSON: {e}")),
        Ok(req) => match parse_pkg_ipc_request(&req) {
            Err((code, msg)) => {
                if let Ok(a) = audit.lock() {
                    a.record(
                        req.get_str("correlation_id").unwrap_or("pkg-none"),
                        "aegis-web",
                        "pkg-ipc",
                        "validation",
                        code,
                        "denied",
                        &msg,
                    );
                }
                make_err_code(code, msg)
            }
            Ok(PkgIpcRequest::UpdateCtl { action, bundle_path, dependencies, correlation_id }) => {
                handle_update_ctl(action, bundle_path, dependencies, &correlation_id, &audit)
            }
            Ok(PkgIpcRequest::AptCtl { action, package, mode, query, packages, correlation_id }) => {
                handle_apt_ctl(action, package, mode, query, packages, &correlation_id, &audit)
            }
            Ok(PkgIpcRequest::KernelCtl { action, kernel_version, correlation_id }) => {
                handle_kernel_ctl(action, kernel_version, &correlation_id, &audit)
            }
            Ok(PkgIpcRequest::RepoCtl { action, file, enabled, uri, suite, components, signed_by, correlation_id }) => {
                handle_repo_ctl(action, file, enabled, uri, suite, components, signed_by, &correlation_id, &audit)
            }
        },
    };
    let _ = writeln!(writer, "{}", resp.to_json_string());
}

fn main() -> std::io::Result<()> {
    let sock_path = PathBuf::from(env::var("AEGIS_PKG_SOCKET").unwrap_or_else(|_| "/run/aegis/pkg-agent.sock".into()));
    let audit_path = PathBuf::from("/var/lib/aegis/pkg-agent-audit.jsonl");
    if let Some(p) = sock_path.parent() {
        fs::create_dir_all(p)?;
    }
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660));
    let audit = Arc::new(Mutex::new(AuditLog::new(audit_path, 2000)));
    println!("aegis-pkg listening on {}", sock_path.display());
    for inc in listener.incoming() {
        if let Ok(stream) = inc {
            let a = Arc::clone(&audit);
            thread::spawn(move || handle_req(stream, a));
        }
    }
    Ok(())
}
