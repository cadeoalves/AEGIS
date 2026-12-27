//! Operating System, Kernel, Hardware, Service Manager & Background Task Engine (Phase 17.3).
//! Strictly read-only / allowlisted operations — NO unrestricted shell, apt, or systemctl access.
#![forbid(unsafe_code)]

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::Path;
use std::process::Command;

pub const DEFAULT_TASKS_PATH: &str = "/var/lib/aegis/tasks/queue.json";

pub const ALLOWED_SERVICES: &[(&str, &str, bool)] = &[
    ("aegis-web", "AEGIS Control Plane (unprivileged)", true),
    ("aegis-fw-agent", "AEGIS Privileged Firewall IPC Agent", true),
    ("aegis-dns-proxy", "AEGIS DNS Intelligence Proxy", false),
    ("aegis-update-server", "AEGIS AGP Update Server", false),
    ("aegis-clusterd", "AEGIS Cluster & Continuity Daemon", false),
    ("nftables", "Linux nftables Firewall Engine", true),
    ("nginx", "HTTPS Reverse Proxy", true),
    ("suricata", "Suricata IDS/IPS Engine", false),
    ("systemd-networkd", "Network Configuration Manager", true),
    ("qemu-guest-agent", "Proxmox QEMU Guest Agent", false),
];

fn read_first_line(path: &str) -> String {
    fs::read_to_string(path).ok().and_then(|s| s.lines().next().map(|l| l.trim().to_string())).unwrap_or_default()
}

pub fn os_info_json() -> Value {
    let os_rel = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let mut pretty = String::new();
    let mut id = String::new();
    let mut version_id = String::new();
    for line in os_rel.lines() {
        if let Some(v) = line.strip_prefix("PRETTY_NAME=") { pretty = v.trim_matches('"').into(); }
        if let Some(v) = line.strip_prefix("ID=") { id = v.trim_matches('"').into(); }
        if let Some(v) = line.strip_prefix("VERSION_ID=") { version_id = v.trim_matches('"').into(); }
    }
    let hostname = read_first_line("/etc/hostname");
    let arch = Command::new("uname").arg("-m").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    let kernel = read_first_line("/proc/sys/kernel/osrelease");
    let aegis_ver = read_first_line("/etc/aegis/version");
    let reboot_required = Path::new("/var/run/reboot-required").exists();
    let uefi = Path::new("/sys/firmware/efi").exists();
    obj(vec![
        ("pretty_name", Value::String(if pretty.is_empty() { "Debian GNU/Linux 13 (trixie)".into() } else { pretty })),
        ("distro_id", Value::String(id)),
        ("version_id", Value::String(version_id)),
        ("hostname", Value::String(hostname)),
        ("architecture", Value::String(arch)),
        ("kernel", Value::String(kernel)),
        ("aegis_version", Value::String(aegis_ver)),
        ("boot_mode", Value::String(if uefi { "UEFI".into() } else { "BIOS".into() })),
        ("reboot_required", Value::Bool(reboot_required)),
        ("apt_sources_present", Value::Bool(Path::new("/etc/apt/sources.list").exists() || Path::new("/etc/apt/sources.list.d").exists())),
    ])
}

pub fn kernel_info_json() -> Value {
    let running = read_first_line("/proc/sys/kernel/osrelease");
    let mut installed: Vec<Value> = Vec::new();
    if let Ok(rd) = fs::read_dir("/boot") {
        let mut names: Vec<String> = rd.filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("vmlinuz-"))
            .map(|n| n.trim_start_matches("vmlinuz-").to_string())
            .collect();
        names.sort();
        for k in names {
            let initrd = Path::new(&format!("/boot/initrd.img-{k}")).exists();
            installed.push(obj(vec![
                ("version", Value::String(k.clone())),
                ("running", Value::Bool(k == running)),
                ("initrd_present", Value::Bool(initrd)),
                ("protected", Value::Bool(k == running)),
            ]));
        }
    }
    let mods = fs::read_to_string("/proc/modules").unwrap_or_default();
    let net_caps = ["nf_tables", "nf_conntrack", "nf_nat", "wireguard", "sch_cake", "sch_fq_codel", "8021q", "vxlan", "xfrm_user"]
        .iter().map(|m| {
            let loaded = mods.lines().any(|l| l.starts_with(&format!("{m} ")));
            obj(vec![("module", Value::String((*m).into())), ("loaded", Value::Bool(loaded))])
        }).collect();
    obj(vec![
        ("running", Value::String(running)),
        ("channel", Value::String("debian-stable".into())),
        ("installed_kernels", Value::Array(installed)),
        ("networking_modules", Value::Array(net_caps)),
        ("recovery_note", Value::String("Running kernel and last known-good recovery kernel are protected from removal.".into())),
    ])
}

pub fn hardware_info_json() -> Value {
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let mut model = String::new();
    let mut cores = 0u64;
    let mut flags = String::new();
    for line in cpuinfo.lines() {
        if line.starts_with("model name") && model.is_empty() {
            model = line.split_once(':').map(|x| x.1.trim().into()).unwrap_or_default();
        }
        if line.starts_with("processor") { cores += 1; }
        if line.starts_with("flags") && flags.is_empty() {
            flags = line.split_once(':').map(|x| x.1.trim().into()).unwrap_or_default();
        }
    }
    let has_flag = |f: &str| flags.split_whitespace().any(|x| x == f);
    let mut nics: Vec<Value> = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/class/net") {
        for e in rd.filter_map(|x| x.ok()) {
            let name = e.file_name().to_string_lossy().to_string();
            if name == "lo" { continue; }
            let op = read_first_line(&format!("/sys/class/net/{name}/operstate"));
            let mtu = read_first_line(&format!("/sys/class/net/{name}/mtu"));
            let driver = fs::read_link(format!("/sys/class/net/{name}/device/driver"))
                .ok().and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_string()))
                .unwrap_or_else(|| "virtual/unknown".into());
            nics.push(obj(vec![
                ("name", Value::String(name)),
                ("operstate", Value::String(op)),
                ("mtu", Value::String(mtu)),
                ("driver", Value::String(driver)),
            ]));
        }
    }
    obj(vec![
        ("cpu_model", Value::String(model)),
        ("cpu_cores", Value::Number(cores as f64)),
        ("aes_ni", Value::Bool(has_flag("aes"))),
        ("virtualization", Value::Bool(has_flag("vmx") || has_flag("svm") || has_flag("hypervisor"))),
        ("tpm_present", Value::Bool(Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists())),
        ("uefi_present", Value::Bool(Path::new("/sys/firmware/efi").exists())),
        ("interfaces", Value::Array(nics)),
    ])
}

pub fn services_status_json() -> Value {
    let rows: Vec<Value> = ALLOWED_SERVICES.iter().map(|(name, desc, protected)| {
        let state = Command::new("systemctl").args(["is-active", name]).output()
            .ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown".into());
        let enabled = Command::new("systemctl").args(["is-enabled", name]).output()
            .ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown".into());
        obj(vec![
            ("name", Value::String((*name).into())),
            ("description", Value::String((*desc).into())),
            ("state", Value::String(state)),
            ("enabled", Value::String(enabled)),
            ("protected", Value::Bool(*protected)),
        ])
    }).collect();
    obj(vec![("services", Value::Array(rows))])
}

pub fn list_tasks(path: &Path) -> Value {
    let tasks = fs::read_to_string(path).ok()
        .and_then(|raw| json::parse(&raw).ok())
        .and_then(|v| match v { Value::Array(a) => Some(a), _ => None })
        .unwrap_or_default();
    obj(vec![("tasks", Value::Array(tasks))])
}

fn load_tasks_vec(path: &Path) -> Vec<Value> {
    match list_tasks(path).get("tasks").cloned() {
        Some(Value::Array(a)) => a,
        _ => Vec::new(),
    }
}

fn save_tasks_vec(path: &Path, mut tasks: Vec<Value>) -> Result<(), String> {
    if tasks.len() > 200 {
        let d = tasks.len() - 200;
        tasks.drain(0..d);
    }
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    atomic_write_file(path, Value::Array(tasks).to_json_string().as_bytes(), Some(0o640))
        .map_err(|e| e.to_string())
}

pub fn enqueue_task(path: &Path, name: &str, category: &str, actor: &str) -> Result<Value, String> {
    let allowed_cats = ["integrity_check", "backup_verify", "feed_refresh", "diagnostics", "kernel_check", "report", "platform_update"];
    if !allowed_cats.contains(&category) {
        return Err(format!("Unsupported task category '{category}'"));
    }
    let mut tasks = load_tasks_vec(path);
    let now = now_epoch();
    let id = format!("task-{now}-{}", tasks.len() + 1);
    let entry = obj(vec![
        ("id", Value::String(id)),
        ("name", Value::String(name.trim().chars().take(80).collect())),
        ("category", Value::String(category.into())),
        ("actor", Value::String(actor.into())),
        ("state", Value::String("queued".into())),
        ("progress", Value::Number(0.0)),
        ("created_at", Value::Number(now as f64)),
        ("updated_at", Value::Number(now as f64)),
        ("started_at", Value::Null),
        ("finished_at", Value::Null),
        ("logs", Value::Array(vec![Value::String(format!("[{now}] Enqueued '{category}' by {actor}"))])),
        ("note", Value::String("Persisted in /var/lib/aegis/tasks/queue.json (survives logout/reboot).".into())),
    ]);
    tasks.push(entry.clone());
    save_tasks_vec(path, tasks)?;
    Ok(entry)
}

fn run_task_action(category: &str) -> Result<Vec<String>, String> {
    let now = now_epoch();
    match category {
        "integrity_check" => {
            let target = if Path::new("/usr/local/bin/aegis").exists() { "/usr/local/bin/aegis" } else { "/etc/os-release" };
            let out = Command::new("sha256sum").arg(target).output().map_err(|e| e.to_string())?;
            let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let ver = read_first_line("/etc/aegis/version");
            Ok(vec![
                format!("[{now}] Integrity check target: {target}"),
                format!("[{now}] SHA-256: {line}"),
                format!("[{now}] Installed version: {}", if ver.is_empty() { "dev/container" } else { &ver }),
            ])
        }
        "backup_verify" => {
            let users_ok = Path::new("/var/lib/aegis/users.json").exists();
            let bdir = Path::new("/var/lib/aegis/backups");
            let bcnt = fs::read_dir(bdir).map(|r| r.count()).unwrap_or(0);
            Ok(vec![
                format!("[{now}] users.json present: {users_ok}"),
                format!("[{now}] backup directory snapshots: {bcnt}"),
            ])
        }
        "kernel_check" => {
            let k = kernel_info_json();
            let running = k.get_str("running").unwrap_or("unknown");
            let mods = k.get("networking_modules").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
            Ok(vec![
                format!("[{now}] Running kernel: {running}"),
                format!("[{now}] Inspected {mods} networking kernel modules"),
            ])
        }
        "diagnostics" => {
            let out = Command::new("uname").args(["-s", "-r", "-m"]).output().map_err(|e| e.to_string())?;
            let info = String::from_utf8_lossy(&out.stdout).trim().to_string();
            Ok(vec![format!("[{now}] Diagnostic snapshot: {info}")])
        }
        "feed_refresh" => {
            let ds = Path::new("/var/lib/aegis/dns_shield/config.json").exists();
            let ti = Path::new("/var/lib/aegis/threat-intel").exists();
            Ok(vec![
                format!("[{now}] DNS Shield config present: {ds}"),
                format!("[{now}] Threat Intel store present: {ti}"),
            ])
        }
        "report" => {
            let os = os_info_json();
            Ok(vec![format!("[{now}] Report task snapshot host={}", os.get_str("hostname").unwrap_or("aegis"))])
        }
        _ => Err(format!("Unsupported task category '{category}'")),
    }
}

pub fn execute_task(path: &Path, id: &str) -> Result<Value, String> {
    let mut tasks = load_tasks_vec(path);
    let idx = tasks.iter().position(|t| t.get_str("id") == Some(id)).ok_or("task not found")?;
    let state = tasks[idx].get_str("state").unwrap_or("");
    if state == "cancelled" {
        return Err("cannot execute cancelled task without retry".into());
    }
    let cat = tasks[idx].get_str("category").unwrap_or("").to_string();
    let t0 = now_epoch();
    if let Value::Object(ref mut m) = tasks[idx] {
        m.insert("state".into(), Value::String("running".into()));
        m.insert("progress".into(), Value::Number(50.0));
        m.insert("started_at".into(), Value::Number(t0 as f64));
        m.insert("updated_at".into(), Value::Number(t0 as f64));
    }
    save_tasks_vec(path, tasks.clone())?;

    let res = run_task_action(&cat);
    let t1 = now_epoch();
    if let Value::Object(ref mut m) = tasks[idx] {
        let mut logs = match m.get("logs").cloned() { Some(Value::Array(a)) => a, _ => Vec::new() };
        match res {
            Ok(lines) => {
                for l in lines { logs.push(Value::String(l)); }
                logs.push(Value::String(format!("[{t1}] Task completed successfully (100%).")));
                m.insert("state".into(), Value::String("completed".into()));
                m.insert("progress".into(), Value::Number(100.0));
            }
            Err(e) => {
                logs.push(Value::String(format!("[{t1}] Task failed: {e}")));
                m.insert("state".into(), Value::String("failed".into()));
            }
        }
        m.insert("logs".into(), Value::Array(logs));
        m.insert("finished_at".into(), Value::Number(t1 as f64));
        m.insert("updated_at".into(), Value::Number(t1 as f64));
    }
    let updated = tasks[idx].clone();
    save_tasks_vec(path, tasks)?;
    Ok(updated)
}

pub fn cancel_task(path: &Path, id: &str, actor: &str) -> Result<Value, String> {
    let mut tasks = load_tasks_vec(path);
    let idx = tasks.iter().position(|t| t.get_str("id") == Some(id)).ok_or("task not found")?;
    let state = tasks[idx].get_str("state").unwrap_or("");
    if !matches!(state, "queued" | "running") {
        return Err(format!("task in state '{state}' cannot be cancelled"));
    }
    let now = now_epoch();
    if let Value::Object(ref mut m) = tasks[idx] {
        let mut logs = match m.get("logs").cloned() { Some(Value::Array(a)) => a, _ => Vec::new() };
        logs.push(Value::String(format!("[{now}] Cancelled by {actor}.")));
        m.insert("logs".into(), Value::Array(logs));
        m.insert("state".into(), Value::String("cancelled".into()));
        m.insert("finished_at".into(), Value::Number(now as f64));
        m.insert("updated_at".into(), Value::Number(now as f64));
    }
    let updated = tasks[idx].clone();
    save_tasks_vec(path, tasks)?;
    Ok(updated)
}

pub fn retry_task(path: &Path, id: &str, actor: &str) -> Result<Value, String> {
    let mut tasks = load_tasks_vec(path);
    let idx = tasks.iter().position(|t| t.get_str("id") == Some(id)).ok_or("task not found")?;
    let now = now_epoch();
    if let Value::Object(ref mut m) = tasks[idx] {
        let mut logs = match m.get("logs").cloned() { Some(Value::Array(a)) => a, _ => Vec::new() };
        logs.push(Value::String(format!("[{now}] Retried by {actor}.")));
        m.insert("logs".into(), Value::Array(logs));
        m.insert("state".into(), Value::String("queued".into()));
        m.insert("progress".into(), Value::Number(0.0));
        m.insert("finished_at".into(), Value::Null);
        m.insert("updated_at".into(), Value::Number(now as f64));
    }
    save_tasks_vec(path, tasks)?;
    execute_task(path, id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_os_kernel_and_persists_task_queue() {
        let os = os_info_json();
        assert!(os.get_str("kernel").is_some());
        let k = kernel_info_json();
        assert!(k.get("networking_modules").is_some());
        let tmp = Path::new("/tmp/aegis_test_tasks_queue.json");
        let _ = fs::remove_file(tmp);
        assert!(enqueue_task(tmp, "bad", "arbitrary_shell", "admin").is_err());
        let t = enqueue_task(tmp, "Verify Backup", "backup_verify", "admin").unwrap();
        let id = t.get_str("id").unwrap().to_string();
        assert_eq!(t.get_str("state"), Some("queued"));
        let c = cancel_task(tmp, &id, "admin").unwrap();
        assert_eq!(c.get_str("state"), Some("cancelled"));
        let r = retry_task(tmp, &id, "admin").unwrap();
        assert_eq!(r.get_str("state"), Some("completed"));
        assert_eq!(r.get_u64("progress"), Some(100));
        let _ = fs::remove_file(tmp);
    }
}

pub fn upsert_update_task(
    path: &Path,
    task_id: &str,
    target_version: &str,
    state_str: &str,
    progress: u64,
    log_line: &str,
) {
    let mut tasks = load_tasks_vec(path);
    let now = now_epoch();
    if let Some(pos) = tasks.iter().position(|t| t.get_str("id") == Some(task_id)) {
        if let Value::Object(ref mut m) = tasks[pos] {
            m.insert("state".into(), Value::String(state_str.into()));
            m.insert("progress".into(), Value::Number(progress.min(100) as f64));
            m.insert("updated_at".into(), Value::Number(now as f64));
            if state_str == "completed" || state_str == "failed" {
                m.insert("finished_at".into(), Value::Number(now as f64));
            }
            if let Some(Value::Array(ref mut logs)) = m.get_mut("logs") {
                logs.push(Value::String(log_line.into()));
                if logs.len() > 120 {
                    let d = logs.len() - 120;
                    logs.drain(0..d);
                }
            }
        }
    } else {
        let entry = obj(vec![
            ("id", Value::String(task_id.into())),
            ("name", Value::String(format!("Platform Update -> v{target_version}"))),
            ("category", Value::String("platform_update".into())),
            ("actor", Value::String("aegis-updater".into())),
            ("state", Value::String(state_str.into())),
            ("progress", Value::Number(progress.min(100) as f64)),
            ("created_at", Value::Number(now as f64)),
            ("updated_at", Value::Number(now as f64)),
            ("started_at", Value::Number(now as f64)),
            ("finished_at", if state_str == "completed" || state_str == "failed" { Value::Number(now as f64) } else { Value::Null }),
            ("logs", Value::Array(vec![Value::String(log_line.into())])),
            ("note", Value::String("Native AGP/AUP transactional platform upgrade (persists across Web Admin restart).".into())),
        ]);
        tasks.push(entry);
    }
    let _ = save_tasks_vec(path, tasks);
}
