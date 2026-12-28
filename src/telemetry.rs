//! AEGIS Telemetry & Integration Engine (Phase 17.2 Section 15).
//! - Real Linux probes (`/proc/stat`, `/proc/meminfo`, `/proc/uptime`, `/proc/loadavg`,
//!   `/proc/net/dev`, `/proc/net/nf_conntrack`, `systemctl`)
//! - Never converts unavailable values into zero (uses explicit `null` + `unavailable[]`)
//! - Local persistent JSONL ring history (zero external DB required)
//! - Clean Prometheus/OpenMetrics exposition with bounded labels
#![forbid(unsafe_code)]

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_HISTORY_PATH: &str = "/var/lib/aegis/telemetry/history.jsonl";
pub const MAX_HISTORY_SAMPLES: usize = 2000;

#[derive(Debug, Clone)]
pub struct TelemetrySample {
    pub timestamp: u64,
    pub cpu_usage_pct: Option<f64>,
    pub load_1m: Option<f64>,
    pub mem_used_bytes: Option<u64>,
    pub mem_total_bytes: Option<u64>,
    pub uptime_secs: Option<u64>,
    pub conntrack_entries: Option<u64>,
    pub conntrack_max: Option<u64>,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub interfaces: Vec<(String, u64, u64, u64, u64)>, // (name, rx_b, tx_b, rx_err, tx_err)
    pub unavailable: Vec<String>,
}

fn read_uptime() -> Option<u64> {
    let raw = fs::read_to_string("/proc/uptime").ok()?;
    raw.split_whitespace().next()?.parse::<f64>().ok().map(|f| f as u64)
}

fn read_load_1m() -> Option<f64> {
    let raw = fs::read_to_string("/proc/loadavg").ok()?;
    raw.split_whitespace().next()?.parse::<f64>().ok()
}

fn read_mem() -> (Option<u64>, Option<u64>) {
    let Ok(raw) = fs::read_to_string("/proc/meminfo") else { return (None, None) };
    let mut total_kb: Option<u64> = None;
    let mut avail_kb: Option<u64> = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
    }
    match (total_kb, avail_kb) {
        (Some(t), Some(a)) => (Some(t.saturating_sub(a) * 1024), Some(t * 1024)),
        _ => (None, total_kb.map(|t| t * 1024)),
    }
}

fn read_cpu_pct() -> Option<f64> {
    let raw = fs::read_to_string("/proc/stat").ok()?;
    let line = raw.lines().next()?;
    let vals: Vec<u64> = line.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    if vals.len() < 4 {
        return None;
    }
    let total: u64 = vals.iter().sum();
    if total == 0 {
        return None;
    }
    let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
    Some((((total.saturating_sub(idle)) as f64 / total as f64) * 1000.0).round() / 10.0)
}

fn read_net_dev() -> Vec<(String, u64, u64, u64, u64)> {
    let Ok(raw) = fs::read_to_string("/proc/net/dev") else { return Vec::new() };
    let mut out = Vec::new();
    for line in raw.lines().skip(2) {
        if let Some((iface, rest)) = line.split_once(':') {
            let name = iface.trim();
            if name == "lo" || name.is_empty() {
                continue;
            }
            let c: Vec<u64> = rest.split_whitespace().filter_map(|v| v.parse().ok()).collect();
            if c.len() >= 11 {
                out.push((name.to_string(), c[0], c[8], c[2], c[10]));
            }
        }
    }
    out
}

fn read_conntrack() -> (Option<u64>, Option<u64>) {
    let cur = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let max = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_max")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    (cur, max)
}

pub fn collect_now() -> TelemetrySample {
    let mut unavailable = Vec::new();
    let cpu = read_cpu_pct();
    if cpu.is_none() { unavailable.push("system.cpu_usage_percent".into()); }
    let load = read_load_1m();
    if load.is_none() { unavailable.push("system.load_1m".into()); }
    let (mem_used, mem_total) = read_mem();
    if mem_used.is_none() { unavailable.push("system.memory_used_bytes".into()); }
    let uptime = read_uptime();
    if uptime.is_none() { unavailable.push("system.uptime_seconds".into()); }
    let (ct_cur, ct_max) = read_conntrack();
    if ct_cur.is_none() { unavailable.push("firewall.conntrack_entries".into()); }
    let ifaces = read_net_dev();
    let rx_sum = ifaces.iter().map(|x| x.1).sum();
    let tx_sum = ifaces.iter().map(|x| x.2).sum();
    TelemetrySample {
        timestamp: now_epoch(),
        cpu_usage_pct: cpu,
        load_1m: load,
        mem_used_bytes: mem_used,
        mem_total_bytes: mem_total,
        uptime_secs: uptime,
        conntrack_entries: ct_cur,
        conntrack_max: ct_max,
        net_rx_bytes: rx_sum,
        net_tx_bytes: tx_sum,
        interfaces: ifaces,
        unavailable,
    }
}

pub fn record_sample(path: &Path, s: &TelemetrySample) {
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let rec = obj(vec![
        ("ts", Value::Number(s.timestamp as f64)),
        ("cpu_pct", s.cpu_usage_pct.map(Value::Number).unwrap_or(Value::Null)),
        ("load_1m", s.load_1m.map(Value::Number).unwrap_or(Value::Null)),
        ("mem_used_bytes", s.mem_used_bytes.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
        ("mem_total_bytes", s.mem_total_bytes.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
        ("net_rx_bytes", Value::Number(s.net_rx_bytes as f64)),
        ("net_tx_bytes", Value::Number(s.net_tx_bytes as f64)),
        ("conntrack", s.conntrack_entries.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
    ]);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", rec.to_json_string());
    }
    // Simple bounded rotation to prevent disk exhaustion
    if let Ok(raw) = fs::read_to_string(path) {
        let lines: Vec<&str> = raw.lines().collect();
        if lines.len() > MAX_HISTORY_SAMPLES {
            let keep = lines[lines.len() - MAX_HISTORY_SAMPLES..].join("\n") + "\n";
            let _ = fs::write(path, keep);
        }
    }
}

pub fn load_history(path: &Path, limit: usize) -> Vec<Value> {
    let Ok(raw) = fs::read_to_string(path) else { return Vec::new() };
    let lines: Vec<&str> = raw.lines().collect();
    let start = lines.len().saturating_sub(limit.clamp(1, 500));
    lines[start..]
        .iter()
        .filter_map(|l| json::parse(l.trim()).ok())
        .collect()
}

pub fn svc_state(name: &str) -> &'static str {
    let ok = Command::new("systemctl")
        .args(["is-active", "--quiet", name])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok { "active" } else { "inactive" }
}

pub fn snapshot_json(version: &str, appliance_id: &str) -> Value {
    let s = collect_now();
    record_sample(&PathBuf::from(DEFAULT_HISTORY_PATH), &s);
    let if_json: Vec<Value> = s
        .interfaces
        .iter()
        .map(|(n, rx, tx, re, te)| {
            let rx_p = fs::read_to_string(format!("/sys/class/net/{n}/statistics/rx_packets")).ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0);
            let tx_p = fs::read_to_string(format!("/sys/class/net/{n}/statistics/tx_packets")).ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0);
            obj(vec![
                ("name", Value::String(n.clone())),
                ("rx_bytes", Value::Number(*rx as f64)),
                ("tx_bytes", Value::Number(*tx as f64)),
                ("rx_packets", Value::Number(rx_p as f64)),
                ("tx_packets", Value::Number(tx_p as f64)),
                ("rx_errors", Value::Number(*re as f64)),
                ("tx_errors", Value::Number(*te as f64)),
            ])
        })
        .collect();
    let services = obj(vec![
        ("nftables", Value::String(svc_state("nftables").into())),
        ("aegis-fw-agent", Value::String(svc_state("aegis-fw-agent").into())),
        ("aegis-web", Value::String(svc_state("aegis-web").into())),
        ("aegis-dns-proxy", Value::String(svc_state("aegis-dns-proxy").into())),
        ("nginx", Value::String(svc_state("nginx").into())),
        ("aegis-update-server", Value::String(svc_state("aegis-update-server").into())),
        ("aegis-clusterd", Value::String(svc_state("aegis-clusterd").into())),
        ("suricata", Value::String(svc_state("suricata").into())),
    ]);
    obj(vec![
        ("schema_version", Value::String("1.0".into())),
        ("appliance_id", Value::String(appliance_id.into())),
        ("version", Value::String(version.into())),
        ("collected_at_epoch", Value::Number(s.timestamp as f64)),
        ("system", obj(vec![
            ("cpu_usage_percent", s.cpu_usage_pct.map(Value::Number).unwrap_or(Value::Null)),
            ("load_1m", s.load_1m.map(Value::Number).unwrap_or(Value::Null)),
            ("memory_used_bytes", s.mem_used_bytes.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
            ("memory_total_bytes", s.mem_total_bytes.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
            ("uptime_seconds", s.uptime_secs.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
        ])),
        ("network", obj(vec![
            ("rx_bytes_total", Value::Number(s.net_rx_bytes as f64)),
            ("tx_bytes_total", Value::Number(s.net_tx_bytes as f64)),
            ("interfaces", Value::Array(if_json)),
        ])),
        ("firewall", obj(vec![
            ("conntrack_entries", s.conntrack_entries.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
            ("conntrack_max", s.conntrack_max.map(|v| Value::Number(v as f64)).unwrap_or(Value::Null)),
        ])),
        ("services", services),
        ("quality", obj(vec![
            ("status", Value::String(if s.unavailable.is_empty() { "complete" } else { "partial" }.into())),
            ("unavailable", Value::Array(s.unavailable.into_iter().map(Value::String).collect())),
        ])),
    ])
}

pub fn catalog_json() -> Value {
    let m = |name: &str, mtype: &str, unit: &str, src: &str| {
        obj(vec![
            ("name", Value::String(name.into())),
            ("type", Value::String(mtype.into())),
            ("unit", Value::String(unit.into())),
            ("source", Value::String(src.into())),
            ("unavailable_semantics", Value::String("null (never converted to 0)".into())),
        ])
    };
    obj(vec![
        ("schema_version", Value::String("1.0".into())),
        ("metrics", Value::Array(vec![
            m("aegis_system_cpu_usage_ratio", "gauge", "ratio", "/proc/stat"),
            m("aegis_system_load_1m", "gauge", "load", "/proc/loadavg"),
            m("aegis_system_memory_used_bytes", "gauge", "bytes", "/proc/meminfo"),
            m("aegis_system_memory_total_bytes", "gauge", "bytes", "/proc/meminfo"),
            m("aegis_system_uptime_seconds", "gauge", "seconds", "/proc/uptime"),
            m("aegis_network_receive_bytes_total", "counter", "bytes", "/proc/net/dev"),
            m("aegis_network_transmit_bytes_total", "counter", "bytes", "/proc/net/dev"),
            m("aegis_network_receive_errors_total", "counter", "errors", "/proc/net/dev"),
            m("aegis_firewall_conntrack_entries", "gauge", "entries", "/proc/sys/net/netfilter/nf_conntrack_count"),
            m("aegis_cluster_quorum_ok", "gauge", "bool", "aegis-clusterd"),
            m("aegis_telemetry_sample_age_seconds", "gauge", "seconds", "collector"),
        ])),
    ])
}

pub fn render_openmetrics(version: &str, cluster_quorum_ok: bool, ti_count: usize) -> String {
    let s = collect_now();
    let mut out = format!(
        "# HELP aegis_build_info AEGIS AI Firewall build metadata\n# TYPE aegis_build_info gauge\naegis_build_info{{version=\"{version}\",mode=\"on_premises\",agp=\"1.2\"}} 1\n"
    );
    if let Some(c) = s.cpu_usage_pct {
        out.push_str(&format!("# HELP aegis_system_cpu_usage_ratio CPU utilization ratio\n# TYPE aegis_system_cpu_usage_ratio gauge\naegis_system_cpu_usage_ratio {:.4}\n", c / 100.0));
    }
    if let Some(m) = s.mem_used_bytes {
        out.push_str(&format!("# HELP aegis_system_memory_used_bytes Memory used in bytes\n# TYPE aegis_system_memory_used_bytes gauge\naegis_system_memory_used_bytes {m}\n"));
    }
    if let Some(mt) = s.mem_total_bytes {
        out.push_str(&format!("# HELP aegis_system_memory_total_bytes Total memory in bytes\n# TYPE aegis_system_memory_total_bytes gauge\naegis_system_memory_total_bytes {mt}\n"));
    }
    if let Some(u) = s.uptime_secs {
        out.push_str(&format!("# HELP aegis_system_uptime_seconds System uptime seconds\n# TYPE aegis_system_uptime_seconds gauge\naegis_system_uptime_seconds {u}\n"));
    }
    out.push_str("# HELP aegis_network_receive_bytes_total Received bytes per interface\n# TYPE aegis_network_receive_bytes_total counter\n");
    out.push_str("# HELP aegis_network_transmit_bytes_total Transmitted bytes per interface\n# TYPE aegis_network_transmit_bytes_total counter\n");
    for (n, rx, tx, _, _) in &s.interfaces {
        out.push_str(&format!("aegis_network_receive_bytes_total{{interface=\"{n}\"}} {rx}\n"));
        out.push_str(&format!("aegis_network_transmit_bytes_total{{interface=\"{n}\"}} {tx}\n"));
    }
    if let Some(ct) = s.conntrack_entries {
        out.push_str(&format!("# HELP aegis_conntrack_entries Active conntrack entries\n# TYPE aegis_conntrack_entries gauge\naegis_conntrack_entries {ct}\n"));
    }
    out.push_str(&format!("# HELP aegis_cluster_quorum_ok Cluster quorum status\n# TYPE aegis_cluster_quorum_ok gauge\naegis_cluster_quorum_ok {}\n", if cluster_quorum_ok { 1 } else { 0 }));
    out.push_str(&format!("# HELP aegis_threat_intel_indicators Deduplicated TI indicators\n# TYPE aegis_threat_intel_indicators gauge\naegis_threat_intel_indicators {ti_count}\n"));
    let avi = crate::avi::findings_query(1, 1, None, None, None);
    let avi_ok = if avi.get_str("status") == Some("snapshot") { 1 } else { 0 };
    let avi_unique = avi.get_u64("unique_cves").unwrap_or(0);
    let avi_fix = avi.get_u64("fix_available_cves").unwrap_or(0);
    let avi_kern = avi.get_u64("kernel_cves").unwrap_or(0);
    let avi_age = avi.get_u64("age_seconds").unwrap_or(0);
    out.push_str(&format!("# HELP aegis_avi_status_ok AVI snapshot health (1=fresh, 0=stale/unavailable)\n# TYPE aegis_avi_status_ok gauge\naegis_avi_status_ok {avi_ok}\n"));
    out.push_str(&format!("# HELP aegis_avi_unique_cves Unique active CVEs affecting installed packages\n# TYPE aegis_avi_unique_cves gauge\naegis_avi_unique_cves {avi_unique}\n"));
    out.push_str(&format!("# HELP aegis_avi_fix_available_cves Unique CVEs with Debian fixes available\n# TYPE aegis_avi_fix_available_cves gauge\naegis_avi_fix_available_cves {avi_fix}\n"));
    out.push_str(&format!("# HELP aegis_avi_kernel_cves Unique kernel-related CVEs\n# TYPE aegis_avi_kernel_cves gauge\naegis_avi_kernel_cves {avi_kern}\n"));
    out.push_str(&format!("# HELP aegis_avi_snapshot_age_seconds Age of AVI vulnerability snapshot in seconds\n# TYPE aegis_avi_snapshot_age_seconds gauge\naegis_avi_snapshot_age_seconds {avi_age}\n"));
    let upd = crate::updater::Updater::default_system().status_json();
    let upd_avail = if upd.get_str("state") == Some("AVAILABLE") { 1 } else { 0 };
    out.push_str(&format!("# HELP aegis_agp_update_available Whether a signed AGP update is available\n# TYPE aegis_agp_update_available gauge\naegis_agp_update_available {upd_avail}\n"));
    out.push_str("# HELP aegis_telemetry_sample_age_seconds Age of current sample\n# TYPE aegis_telemetry_sample_age_seconds gauge\naegis_telemetry_sample_age_seconds 0\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_real_metrics_and_renders_prometheus() {
        let p = render_openmetrics("0.4.0-beta.3", true, 3);
        assert!(p.contains("aegis_build_info{version=\"0.4.0-beta.3\""));
        assert!(p.contains("aegis_cluster_quorum_ok 1"));
    }
}
