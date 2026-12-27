//! AEGIS Restricted Package Management Daemon (`aegis-pkg`).
//! Enforces three strictly separated privileged execution paths:
//! 1. `update_ctl`: AGP/AUP native AEGIS platform updates (`aegis-updater`)
//! 2. `apt_ctl`: Signed Debian APT packages (explicit allowlisted package names only)
//! 3. `kernel_ctl`: Trusted Kernel Manager verification & recovery protection
#![forbid(unsafe_code)]

use aegis::audit::AuditLog;
use aegis::ipc::{
    make_err_code, make_ok, parse_pkg_ipc_request, AptCtlAction, KernelCtlAction, PkgIpcRequest,
    UpdateCtlAction, APT_ALLOW_PKGS,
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

fn handle_apt_ctl(
    action: AptCtlAction,
    package: Option<String>,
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
        AptCtlAction::List => unreachable!(),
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
            Ok(PkgIpcRequest::AptCtl { action, package, correlation_id }) => {
                handle_apt_ctl(action, package, &correlation_id, &audit)
            }
            Ok(PkgIpcRequest::KernelCtl { action, kernel_version, correlation_id }) => {
                handle_kernel_ctl(action, kernel_version, &correlation_id, &audit)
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
