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
            let _ = Command::new("systemctl").args(["reset-failed", "aegis-updater-offline.service"]).output();
            match Command::new("systemd-run")
                .args([
                    "--no-block",
                    "--collect",
                    "--unit=aegis-updater-offline",
                    "/usr/local/bin/aegis-updater",
                    "install-offline",
                    &bundle,
                ])
                .output()
            {
                Ok(o) if o.status.success() => {
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "update_offline", &bundle, "started", "async");
                    }
                    make_ok(obj(vec![
                        ("ok", Value::Bool(true)),
                        ("started", Value::Bool(true)),
                        ("unit", Value::String("aegis-updater-offline.service".into())),
                    ]))
                }
                Ok(o) => make_err_code(
                    "ERR_UPDATE_FAILED",
                    format!("offline install start failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
                ),
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("systemd-run spawn failed: {e}")),
            }
        }
        UpdateCtlAction::SetChannel => {
            let ch = bundle_path.unwrap_or_default();
            let u = aegis::updater::Updater::default_system();
            let _lock = match u.acquire_lock() {
                Ok(l) => l,
                Err(e) => return make_err_code("ERR_CONCURRENT_UPDATE", e.to_string()),
            };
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

/// Query an exact dpkg status record; a retained config is not an installed package.
fn parse_dpkg_record(raw: &str, package: &str) -> Result<Option<(String, String)>, String> {
    let line = raw.trim_end_matches('\n');
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != 5 || fields[0].split(':').next() != Some(package.split(':').next().unwrap_or(package)) {
        return Err("unexpected dpkg-query package record".into());
    }
    if fields[2] != "ok" {
        return Err(format!("dpkg reports inconsistent state: {}", fields[2]));
    }
    match fields[1] {
        "installed" if !fields[3].is_empty() && !fields[4].is_empty() => Ok(Some((fields[3].into(), fields[4].into()))),
        "not-installed" | "config-files" => Ok(None),
        _ => Err(format!("dpkg reports incomplete package state: {}", fields[1])),
    }
}

const APT_PROTECTED_PKGS: &[&str] = &[
    "aegis", "systemd", "udev", "grub-pc", "grub-efi-amd64", "grub-common",
    "nftables", "ifupdown", "iproute2", "apt", "dpkg", "openssh-server",
    "openssl", "libc6", "base-files", "init", "ca-certificates",
];

fn is_protected_package(pkg: &str) -> bool {
    let base = pkg.split(':').next().unwrap_or(pkg).trim();
    APT_PROTECTED_PKGS.contains(&base) || base.starts_with("linux-image-")
}

fn estimate_service_impacts(apt_output: &str) -> Vec<Value> {
    let service_map = [
        ("nginx", "nginx.service"),
        ("unbound", "unbound.service"),
        ("dnsmasq", "dnsmasq.service"),
        ("suricata", "suricata.service"),
        ("wireguard", "wg-quick@wg0.service"),
        ("frr", "frr.service"),
        ("openssh", "ssh.service"),
        ("nftables", "nftables.service"),
        ("openssl", "aegis-web.service"),
        ("aegis", "aegis-web.service"),
    ];
    let lower = apt_output.to_lowercase();
    let mut impacts = Vec::new();
    for (needle, svc) in service_map {
        if lower.contains(needle) && !impacts.iter().any(|v: &Value| v.as_str() == Some(svc)) {
            impacts.push(Value::String(svc.into()));
        }
    }
    impacts
}

fn dpkg_installed_record(package: &str) -> Result<Option<(String, String)>, String> {
    let out = Command::new("dpkg-query")
        .env("LC_ALL", "C")
        .args(["-W", "-f=${binary:Package}\t${db:Status-Status}\t${db:Status-Eflag}\t${Version}\t${Architecture}\n", package])
        .output().map_err(|e| format!("dpkg-query failed: {e}"))?;
    if out.status.success() {
        return parse_dpkg_record(&String::from_utf8_lossy(&out.stdout), package);
    }
    if out.status.code() == Some(1) && out.stdout.is_empty()
        && String::from_utf8_lossy(&out.stderr).contains("no packages found matching") {
        return Ok(None);
    }
    Err(format!("dpkg-query failed for {package}: {}", String::from_utf8_lossy(&out.stderr).trim()))
}

#[cfg(test)]
mod package_verification_tests {
    use super::*;
    #[test]
    fn exact_installed_state() {
        assert_eq!(parse_dpkg_record("mtr-tiny\tinstalled\tok\t1:0.95-1\tamd64\n", "mtr-tiny").unwrap(),
            Some(("1:0.95-1".into(), "amd64".into())));
        assert_eq!(parse_dpkg_record("mtr-tiny\tconfig-files\tok\t0.95\tamd64\n", "mtr-tiny").unwrap(), None);
        assert!(parse_dpkg_record("mtr-tiny\thalf-installed\tok\t0.95\tamd64", "mtr-tiny").is_err());
        assert!(parse_dpkg_record("mtr-tiny\tinstalled\treinstreq\t0.95\tamd64", "mtr-tiny").is_err());
        assert!(parse_dpkg_record("other\tinstalled\tok\t1\tamd64", "mtr-tiny").is_err());
        assert!(parse_dpkg_record("mtr-tiny\tinstalled\tok\t\tamd64", "mtr-tiny").is_err());
    }

    #[test]
    fn protects_essential_packages_and_maps_service_impacts() {
        assert!(is_protected_package("aegis"));
        assert!(is_protected_package("nftables"));
        assert!(is_protected_package("linux-image-6.12.0-amd64"));
        assert!(!is_protected_package("mtr-tiny"));
        let imp = estimate_service_impacts("Inst nginx-common [1.26] (1.26.1)\nInst unbound (1.22)");
        assert!(imp.iter().any(|v| v.as_str() == Some("nginx.service")));
        assert!(imp.iter().any(|v| v.as_str() == Some("unbound.service")));
    }
}

// Keep security index refresh separate from general Debian indexes.
fn security_apt_args(require_indexes: bool) -> Result<Vec<String>, String> {
    let release = fs::read_to_string("/etc/os-release").map_err(|e| e.to_string())?;
    if !release.lines().any(|l| l == "VERSION_CODENAME=trixie" || l == "VERSION_CODENAME=\"trixie\"") {
        return Err("Security repository requires Debian trixie".into());
    }
    let canonical = include_str!("../../packaging/apt/debian-security.sources");
    let configured = Path::new("/etc/apt/sources.list.d/debian-security.sources");
    if configured.exists() && fs::read_to_string(configured).map_err(|e| e.to_string())?.trim() != canonical.trim() {
        return Err("Dedicated security source differs from the signed Debian default (or is disabled); review repository settings".into());
    }
    if !Path::new("/usr/share/keyrings/debian-archive-keyring.gpg").is_file() {
        return Err("Debian archive keyring missing".into());
    }
    let source = Path::new("/var/lib/apt/aegis-security.sources");
    if !source.exists() {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(source).map_err(|e| e.to_string())?;
        f.write_all(canonical.as_bytes()).map_err(|e| e.to_string())?;
    }
    if !fs::symlink_metadata(source).map_err(|e| e.to_string())?.file_type().is_file() ||
        fs::read_to_string(source).map_err(|e| e.to_string())?.trim() != canonical.trim() {
        return Err("Security-only source integrity check failed".into());
    }
    let lists = "/var/lib/apt/lists-aegis-security";
    fs::create_dir_all(lists).map_err(|e| e.to_string())?;
    if require_indexes && !fs::read_dir(lists).map_err(|e| e.to_string())?.filter_map(Result::ok)
        .any(|e| { let n = e.file_name(); let n = n.to_string_lossy(); n.contains("_dists_trixie-security_") && n.contains("_Packages") }) {
        return Err("Security indexes not available: refresh security indexes before simulation or upgrade".into());
    }
    Ok(vec!["-o".into(), format!("Dir::Etc::sourcelist={}", source.display()), "-o".into(), "Dir::Etc::sourceparts=-".into(),
        "-o".into(), format!("Dir::State::lists={lists}")])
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
    if action == AptCtlAction::Inventory {
        let q = query.unwrap_or_default().to_lowercase();
        let out = Command::new("dpkg-query")
            .env("LC_ALL", "C")
            .args(["-W", "-f=${binary:Package}\\t${Version}\\t${Architecture}\\t${db:Status-Status}\\n"])
            .output();
        return match out {
            Ok(o) if o.status.success() => {
                let mut rows = Vec::new();
                for line in String::from_utf8_lossy(&o.stdout).lines() {
                    let cols: Vec<&str> = line.split('\t').collect();
                    if cols.len() >= 4 && cols[3] == "installed" {
                        if !q.is_empty() && !cols[0].to_lowercase().contains(&q) {
                            continue;
                        }
                        rows.push(obj(vec![
                            ("package", Value::String(cols[0].into())),
                            ("version", Value::String(cols[1].into())),
                            ("architecture", Value::String(cols[2].into())),
                            ("protected", Value::Bool(is_protected_package(cols[0]))),
                        ]));
                        if rows.len() >= 250 { break; }
                    }
                }
                make_ok(obj(vec![("packages", Value::Array(rows))]))
            }
            Ok(o) => make_err_code("ERR_UPDATE_FAILED", String::from_utf8_lossy(&o.stderr).trim()),
            Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("dpkg-query failed: {e}")),
        };
    }

    if action == AptCtlAction::Depends {
        let pkg = package.unwrap_or_default();
        let deps_out = Command::new("apt-cache").args(["depends", "--", &pkg]).output();
        let rdeps_out = Command::new("apt-cache").args(["rdepends", "--", &pkg]).output();
        let deps = deps_out.ok().map(|o| String::from_utf8_lossy(&o.stdout).lines().take(60).map(|l| Value::String(l.trim().into())).collect()).unwrap_or_default();
        let rdeps = rdeps_out.ok().map(|o| String::from_utf8_lossy(&o.stdout).lines().take(60).map(|l| Value::String(l.trim().into())).collect()).unwrap_or_default();
        return make_ok(obj(vec![
            ("package", Value::String(pkg)),
            ("depends", Value::Array(deps)),
            ("reverse_depends", Value::Array(rdeps)),
        ]));
    }

    if action == AptCtlAction::Changelog {
        let pkg = package.unwrap_or_default();
        let out = Command::new("apt-get").args(["changelog", "--", &pkg]).output();
        let text = match out {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).chars().take(8192).collect(),
            _ => {
                let gz = format!("/usr/share/doc/{pkg}/changelog.Debian.gz");
                Command::new("zcat").arg(&gz).output().ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).chars().take(8192).collect())
                    .unwrap_or_else(|| "Changelog unavailable offline for this package".into())
            }
        };
        return make_ok(obj(vec![("package", Value::String(pkg)), ("changelog", Value::String(text))]));
    }

    if action == AptCtlAction::List {
        let mut rows = Vec::new();
        for p in APT_ALLOW_PKGS {
            let (installed, ver, arch) = match dpkg_installed_record(p) {
                Ok(Some((v, a))) => (true, v, a),
                Ok(None) => (false, String::new(), String::new()),
                Err(e) => return make_err_code("ERR_UPDATE_FAILED", e),
            };
            rows.push(obj(vec![
                ("package", Value::String((*p).into())),
                ("installed", Value::Bool(installed)),
                ("version", Value::String(ver)),
                ("architecture", Value::String(arch)),
            ]));
        }
        return make_ok(obj(vec![("packages", Value::Array(rows))]));
    }

    if action == AptCtlAction::Refresh {
        if let Err(e) = check_apt_lock_free() {
            return e;
        }
        let mut args = vec!["update".to_string(), "-o".into(), "APT::Update::Error-Mode=any".into(), "-o".into(), "Acquire::Retries=0".into(), "-o".into(), "Acquire::https::Timeout=15".into(), "-o".into(), "Acquire::http::Timeout=15".into()];
        if mode.as_deref() == Some("security") {
            match security_apt_args(false) {
                Ok(a) => args.extend(a),
                Err(e) => return make_err_code("ERR_UPDATE_FAILED", e),
            }
        }
        return match Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(args)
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
        let o = match out {
            Ok(o) if o.status.success() => o,
            Ok(o) => return make_err_code("ERR_UPDATE_FAILED", format!("apt list failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
            Err(e) => return make_err_code("ERR_UPDATE_FAILED", format!("apt unavailable: {e}")),
        };
        {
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
            match security_apt_args(true) {
                Ok(a) => args.extend(a),
                Err(e) => return make_err_code("ERR_UPDATE_FAILED", e),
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
                let txt = String::from_utf8_lossy(&o.stdout).to_string();
                let impacts = estimate_service_impacts(&txt);
                make_ok(obj(vec![
                    ("mode", Value::String(m)),
                    ("simulated", Value::Bool(action == AptCtlAction::SimulateMode)),
                    ("download_only", Value::Bool(action == AptCtlAction::DownloadOnly)),
                    ("service_impacts", Value::Array(impacts)),
                    ("output", Value::String(txt.chars().take(8192).collect())),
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
            if action == AptCtlAction::Remove && is_protected_package(&pkg) {
                return make_err_code(
                    "ERR_RECOVERY_PROTECTED",
                    format!("Refusing removal of essential firewall/system package '{pkg}'"),
                );
            }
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
                    let (ver, arch, installed) = match dpkg_installed_record(&pkg) {
                        Ok(Some((v, a))) if action != AptCtlAction::Remove => (v, a, true),
                        Ok(None) if action == AptCtlAction::Remove => (String::new(), String::new(), false),
                        Ok(_) => return make_err_code("ERR_UPDATE_FAILED", format!("APT exited successfully but dpkg did not confirm {act_str} for {pkg}")),
                        Err(e) => return make_err_code("ERR_UPDATE_FAILED", e),
                    };
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "apt_ctl", &pkg, "ok", act_str);
                    }
                    make_ok(obj(vec![
                        ("package", Value::String(pkg)),
                        ("action", Value::String(act_str.into())),
                        ("ok", Value::Bool(true)),
                        ("version", Value::String(ver)),
                        ("architecture", Value::String(arch)),
                        ("installed", Value::Bool(installed)),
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
        | AptCtlAction::History
        | AptCtlAction::Inventory
        | AptCtlAction::Depends
        | AptCtlAction::Changelog => unreachable!(),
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
    let target = kernel_version.clone().unwrap_or_else(|| running.clone());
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
            let mod_ok = Path::new("/lib/modules").join(&target).exists();
            let has_mod = |name: &str| {
                Path::new("/sys/module").join(name).exists()
                    || Command::new("modinfo").args(["-k", &target, name]).output().map(|o| o.status.success()).unwrap_or(false)
            };
            let ebpf_ok = Path::new("/sys/fs/bpf").exists();
            if let Ok(a) = audit.lock() {
                a.record(cid, "aegis-web", "pkg-ipc", "kernel_verify_boot", &target, "ok", "checked");
            }
            make_ok(obj(vec![
                ("kernel_version", Value::String(target.clone())),
                ("initramfs_present", Value::Bool(initrd)),
                ("vmlinuz_present", Value::Bool(vmlinuz)),
                ("grub_present", Value::Bool(grub)),
                ("modules_present", Value::Bool(mod_ok)),
                ("nftables_compat", Value::Bool(has_mod("nf_tables"))),
                ("wireguard_compat", Value::Bool(has_mod("wireguard"))),
                ("suricata_nfqueue_compat", Value::Bool(has_mod("nfnetlink_queue"))),
                ("vlan_8021q_compat", Value::Bool(has_mod("8021q"))),
                ("bonding_compat", Value::Bool(has_mod("bonding"))),
                ("bridge_compat", Value::Bool(has_mod("bridge"))),
                ("ebpf_xdp_supported", Value::Bool(ebpf_ok)),
            ]))
        }
        KernelCtlAction::ScheduleReboot => {
            let mins = kernel_version.as_deref().and_then(|s| s.parse::<u64>().ok()).unwrap_or(1).clamp(1, 1440);
            match Command::new("systemd-run").args([&format!("--on-active={}m", mins), "systemctl", "reboot"]).output() {
                Ok(o) if o.status.success() => {
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "kernel_schedule_reboot", &format!("+{mins}m"), "ok", "scheduled");
                    }
                    make_ok(obj(vec![("scheduled", Value::Bool(true)), ("minutes", Value::Number(mins as f64))]))
                }
                Ok(o) => make_err_code("ERR_UPDATE_FAILED", String::from_utf8_lossy(&o.stderr).trim()),
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("systemd-run failed: {e}")),
            }
        }
        KernelCtlAction::SetDefault => {
            match Command::new("grub-set-default").arg(&target).output() {
                Ok(o) if o.status.success() => {
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "kernel_set_default", &target, "ok", "grub default updated");
                    }
                    make_ok(obj(vec![("default_entry", Value::String(target)), ("updated", Value::Bool(true))]))
                }
                Ok(o) => make_err_code("ERR_UPDATE_FAILED", String::from_utf8_lossy(&o.stderr).trim()),
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("grub-set-default failed: {e}")),
            }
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
            if !fs::symlink_metadata(p).map(|m| m.is_file()).unwrap_or(false) { return make_err_code("ERR_INVALID_REQUEST", "Repository must be a regular file"); }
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
        RepoCtlAction::Test => {
            let f = file.unwrap_or_default();
            let p = Path::new(&f);
            if !fs::symlink_metadata(p).map(|m| m.is_file()).unwrap_or(false) {
                return make_err_code("ERR_NOT_FOUND", "Repository file not found");
            }
            match Command::new("apt-get").args([
                "update", "-o", "APT::Update::Error-Mode=any", "-o", "APT::Get::List-Cleanup=false",
                "-o", &format!("Dir::Etc::sourcelist={f}"),
                "-o", "Dir::Etc::sourceparts=-",
            ]).output() {
                Ok(o) if o.status.success() => {
                    if let Ok(a) = audit.lock() {
                        a.record(cid, "aegis-web", "pkg-ipc", "repo_test", &f, "ok", "verified");
                    }
                    make_ok(obj(vec![
                        ("file", Value::String(f)),
                        ("reachable", Value::Bool(true)),
                        ("signature_valid", Value::Bool(true)),
                        ("output", Value::String(String::from_utf8_lossy(&o.stdout).chars().take(2048).collect())),
                    ]))
                }
                Ok(o) => make_err_code("ERR_UPDATE_FAILED", format!("Repository verification failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
                Err(e) => make_err_code("ERR_UPDATE_FAILED", format!("apt-get spawn failed: {e}")),
            }
        }
        RepoCtlAction::Add => {
            let u = uri.unwrap_or_default();
            if u.contains("trusted=yes") {
                return make_err_code("ERR_INVALID_REQUEST", "Unsigned repositories (trusted=yes) are prohibited");
            }
            let s = suite.unwrap_or_default();
            let comp = components.unwrap_or_else(|| "main".into());
            let sig = signed_by.unwrap_or_default();
            let slug: String = u.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).take(32).collect();
            let out_path = PathBuf::from(format!("/etc/apt/sources.list.d/aegis-{slug}.sources"));
            let content = format!(
                "Types: deb\nURIs: {u}\nSuites: {s}\nComponents: {comp}\nSigned-By: {sig}\nEnabled: yes\n"
            );
            if !Path::new(&sig).is_file() { return make_err_code("ERR_INVALID_REQUEST", "Repository keyring does not exist"); }
            if let Err(e) = fs::OpenOptions::new().write(true).create_new(true).open(&out_path).and_then(|mut f| f.write_all(content.as_bytes())) {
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
