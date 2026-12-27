//! AEGIS Laboratory Monitor (Phase 17.6.2)
//!
//! Stores and serves real telemetry pushed by AEGIS-LAB-CLIENT (VM 112) via a
//! scoped Bearer token (stored only as SHA-256 hash on disk). Zero mock data,
//! zero shell execution, bounded retention (max 500 entries).

use crate::auth::{constant_time_eq, now_epoch};
use crate::json::{obj, parse, Value};
use crate::omnidefense::csprng_hex;
use crate::store::atomic_write_file;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn sha256_bytes(data: &[u8]) -> Result<String, String> {
    let mut child = Command::new("openssl")
        .args(["dgst", "-sha256", "-r"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("openssl spawn failed: {e}"))?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(data);
    }
    let out = child.wait_with_output().map_err(|e| format!("openssl wait failed: {e}"))?;
    if !out.status.success() {
        return Err("openssl sha256 failed".into());
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let hex = s.split_whitespace().next().unwrap_or("").to_string();
    if hex.len() != 64 {
        return Err("invalid sha256 digest length".into());
    }
    Ok(hex)
}

fn gf(v: &Value, key: &str) -> f64 {
    v.get(key).and_then(|x| x.as_f64()).unwrap_or(0.0)
}

pub const LAB_DIR: &str = "/var/lib/aegis/lab_monitor";
const RESULTS_FILE: &str = "/var/lib/aegis/lab_monitor/results.json";
const TOKEN_FILE: &str = "/var/lib/aegis/lab_monitor/ingest_token.json";
const MAX_HISTORY: usize = 500;

fn load_array(path: &str) -> Vec<Value> {
    let p = Path::new(path);
    let Ok(s) = fs::read_to_string(p) else { return Vec::new(); };
    match parse(&s) {
        Ok(Value::Array(arr)) => arr,
        _ => Vec::new(),
    }
}

fn save_array(path: &str, items: &[Value]) -> Result<(), String> {
    fs::create_dir_all(LAB_DIR).map_err(|e| format!("lab dir mkdir failed: {e}"))?;
    let body = Value::Array(items.to_vec()).to_json_string();
    atomic_write_file(Path::new(path), body.as_bytes(), Some(0o640)).map_err(|e| e.to_string())
}

/// Generates and stores a new scoped ingest token (only SHA-256 hash persisted).
/// Returns the plaintext token ONCE for provisioning AEGIS-LAB-CLIENT.
pub fn rotate_ingest_token() -> Result<Value, String> {
    let raw = format!("aeglab_{}", csprng_hex(24)?);
    let hash = sha256_bytes(raw.as_bytes())?;
    let created = now_epoch();
    let rec = obj(vec![
        ("token_sha256", Value::String(hash)),
        ("created_epoch", Value::Number(created as f64)),
        ("prefix", Value::String(raw.chars().take(12).collect())),
    ]);
    fs::create_dir_all(LAB_DIR).map_err(|e| format!("lab dir mkdir failed: {e}"))?;
    atomic_write_file(Path::new(TOKEN_FILE), rec.to_json_string().as_bytes(), Some(0o600)).map_err(|e| e.to_string())?;
    Ok(obj(vec![
        ("token", Value::String(raw)),
        ("prefix", Value::String(rec.get_str("prefix").unwrap_or("").into())),
        ("created_epoch", Value::Number(created as f64)),
        ("note", Value::String("Store securely on AEGIS-LAB-CLIENT; plaintext is never stored on the firewall.".into())),
    ]))
}

pub fn token_meta() -> Value {
    let Ok(s) = fs::read_to_string(TOKEN_FILE) else {
        return obj(vec![("configured", Value::Bool(false))]);
    };
    let Ok(v) = parse(&s) else {
        return obj(vec![("configured", Value::Bool(false))]);
    };
    obj(vec![
        ("configured", Value::Bool(true)),
        ("prefix", Value::String(v.get_str("prefix").unwrap_or("").into())),
        ("created_epoch", Value::Number(v.get_u64("created_epoch").unwrap_or(0) as f64)),
    ])
}

pub fn verify_ingest_token(candidate: &str) -> bool {
    let c = candidate.trim();
    if c.len() < 16 || c.len() > 160 {
        return false;
    }
    let Ok(s) = fs::read_to_string(TOKEN_FILE) else { return false; };
    let Ok(v) = parse(&s) else { return false; };
    let Some(expected) = v.get_str("token_sha256") else { return false; };
    let Ok(got) = sha256_bytes(c.as_bytes()) else { return false; };
    constant_time_eq(expected.as_bytes(), got.as_bytes())
}

fn clamp_str(v: &Value, key: &str, max_len: usize) -> String {
    v.get_str(key).unwrap_or("").trim().chars().take(max_len).collect()
}

pub fn ingest_result(payload: &Value) -> Result<Value, String> {
    let mut items = load_array(RESULTS_FILE);
    let now = now_epoch();

    // Accept either single test record or batch `{ "results": [...] }`
    let incoming: Vec<&Value> = match payload.get("results") {
        Some(Value::Array(arr)) => arr.iter().take(50).collect(),
        _ => vec![payload],
    };
    if incoming.is_empty() {
        return Err("No laboratory result entries provided".into());
    }

    let mut accepted = 0usize;
    for r in incoming {
        let status = clamp_str(r, "status", 24).to_ascii_lowercase();
        let norm_status = match status.as_str() {
            "pass" | "ok" | "up" => "pass",
            "fail" | "error" | "down" => "fail",
            "warn" | "degraded" => "warn",
            "blocked" => "blocked",
            "skipped" => "skipped",
            _ => "fail",
        };
        let mut entry = BTreeMap::new();
        entry.insert("test_id".into(), Value::String(clamp_str(r, "test_id", 64)));
        entry.insert("category".into(), Value::String(clamp_str(r, "category", 32)));
        entry.insert("timestamp_epoch".into(), Value::Number(r.get_u64("timestamp_epoch").unwrap_or(now) as f64));
        entry.insert("client_id".into(), Value::String({
            let cid = clamp_str(r, "client_id", 48);
            if cid.is_empty() { "aegis-lab-client".into() } else { cid }
        }));
        entry.insert("client_ip".into(), Value::String(clamp_str(r, "client_ip", 48)));
        entry.insert("gateway".into(), Value::String(clamp_str(r, "gateway", 48)));
        entry.insert("dns".into(), Value::String(clamp_str(r, "dns", 48)));
        entry.insert("source_interface".into(), Value::String(clamp_str(r, "source_interface", 32)));
        entry.insert("destination".into(), Value::String(clamp_str(r, "destination", 128)));
        entry.insert("expected".into(), Value::String(clamp_str(r, "expected", 160)));
        entry.insert("actual".into(), Value::String(clamp_str(r, "actual", 240)));
        entry.insert("duration_ms".into(), Value::Number(gf(r, "duration_ms").clamp(0.0, 600_000.0)));
        entry.insert("latency_ms".into(), Value::Number(gf(r, "latency_ms").clamp(0.0, 60_000.0)));
        entry.insert("packet_loss_pct".into(), Value::Number(gf(r, "packet_loss_pct").clamp(0.0, 100.0)));
        entry.insert("status".into(), Value::String(norm_status.into()));
        entry.insert("error".into(), Value::String(clamp_str(r, "error", 240)));
        entry.insert("evidence_ref".into(), Value::String(clamp_str(r, "evidence_ref", 128)));
        entry.insert("cpu_pct".into(), Value::Number(gf(r, "cpu_pct").clamp(0.0, 100.0)));
        entry.insert("mem_pct".into(), Value::Number(gf(r, "mem_pct").clamp(0.0, 100.0)));
        let eid = format!("{}:{}", entry.get("timestamp_epoch").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64, entry.get("test_id").and_then(|v| v.as_str()).unwrap_or(""));
        let dup = items.iter().rev().take(120).any(|x| {
            format!("{}:{}", x.get_u64("timestamp_epoch").unwrap_or(0), x.get_str("test_id").unwrap_or("")) == eid
        });
        if !dup {
            items.push(Value::Object(entry));
            accepted += 1;
        }
    }

    if items.len() > MAX_HISTORY {
        let drop_n = items.len() - MAX_HISTORY;
        items.drain(0..drop_n);
    }
    save_array(RESULTS_FILE, &items)?;
    Ok(obj(vec![
        ("accepted", Value::Number(accepted as f64)),
        ("total_stored", Value::Number(items.len() as f64)),
    ]))
}

pub fn overview_json() -> Value {
    let items = load_array(RESULTS_FILE);
    let now = now_epoch();
    let total = items.len();
    let passed = items.iter().filter(|x| matches!(x.get_str("status"), Some("pass") | Some("blocked"))).count();
    let failed = items.iter().filter(|x| x.get_str("status") == Some("fail")).count();

    let latest = items.last();
    let last_ts = latest.and_then(|x| x.get_u64("timestamp_epoch")).unwrap_or(0);
    let online = last_ts > 0 && now.saturating_sub(last_ts) <= 180;

    let latest_by_cat = |cat: &str| -> Option<&Value> {
        items.iter().rev().find(|x| x.get_str("category") == Some(cat))
    };

    let cat_status = |cat: &str| -> Value {
        if let Some(x) = latest_by_cat(cat) {
            obj(vec![
                ("status", Value::String(x.get_str("status").unwrap_or("unknown").into())),
                ("timestamp_epoch", Value::Number(x.get_u64("timestamp_epoch").unwrap_or(0) as f64)),
                ("latency_ms", Value::Number(gf(x, "latency_ms"))),
                ("packet_loss_pct", Value::Number(gf(x, "packet_loss_pct"))),
                ("actual", Value::String(x.get_str("actual").unwrap_or("").into())),
            ])
        } else {
            obj(vec![("status", Value::String("no_data".into()))])
        }
    };

    let recent: Vec<Value> = items.iter().rev().take(60).cloned().collect();
    let failures: Vec<Value> = items.iter().rev().filter(|x| x.get_str("status") == Some("fail")).take(25).cloned().collect();

    obj(vec![
        ("online", Value::Bool(online)),
        ("last_seen_epoch", Value::Number(last_ts as f64)),
        ("age_secs", Value::Number(if last_ts > 0 { now.saturating_sub(last_ts) as f64 } else { 0.0 })),
        ("client_id", Value::String(latest.and_then(|x| x.get_str("client_id")).unwrap_or("aegis-lab-client").into())),
        ("client_ip", Value::String(latest.and_then(|x| x.get_str("client_ip")).unwrap_or("").into())),
        ("gateway", Value::String(latest.and_then(|x| x.get_str("gateway")).unwrap_or("").into())),
        ("dns", Value::String(latest.and_then(|x| x.get_str("dns")).unwrap_or("").into())),
        ("cpu_pct", Value::Number(latest.map(|x| gf(x, "cpu_pct")).unwrap_or(0.0))),
        ("mem_pct", Value::Number(latest.map(|x| gf(x, "mem_pct")).unwrap_or(0.0))),
        ("total_results", Value::Number(total as f64)),
        ("passed", Value::Number(passed as f64)),
        ("failed", Value::Number(failed as f64)),
        ("checks", obj(vec![
            ("gateway", cat_status("gateway")),
            ("internet", cat_status("internet")),
            ("dns", cat_status("dns")),
            ("https", cat_status("https")),
            ("isolation", cat_status("isolation")),
            ("firewall", cat_status("firewall")),
            ("nat", cat_status("nat")),
            ("dhcp", cat_status("dhcp")),
        ])),
        ("history", Value::Array(recent)),
        ("failures", Value::Array(failures)),
        ("token", token_meta()),
    ])
}

pub fn export_csv() -> String {
    let items = load_array(RESULTS_FILE);
    let mut out = String::from("timestamp_epoch,test_id,category,status,client_ip,destination,latency_ms,packet_loss_pct,duration_ms,actual,error\n");
    let esc = |s: &str| -> String {
        let clean = s.replace('"', "\"\"").replace('\n', " ").replace('\r', " ");
        format!("\"{clean}\"")
    };
    for x in &items {
        out.push_str(&format!(
            "{},{},{},{},{},{},{:.2},{:.2},{:.2},{},{}\n",
            x.get_u64("timestamp_epoch").unwrap_or(0),
            esc(x.get_str("test_id").unwrap_or("")),
            esc(x.get_str("category").unwrap_or("")),
            esc(x.get_str("status").unwrap_or("")),
            esc(x.get_str("client_ip").unwrap_or("")),
            esc(x.get_str("destination").unwrap_or("")),
            gf(x, "latency_ms"),
            gf(x, "packet_loss_pct"),
            gf(x, "duration_ms"),
            esc(x.get_str("actual").unwrap_or("")),
            esc(x.get_str("error").unwrap_or("")),
        ));
    }
    out
}

pub fn prometheus_metrics() -> String {
    let ov = overview_json();
    let online = if ov.get_bool("online").unwrap_or(false) { 1 } else { 0 };
    let total = ov.get_u64("total_results").unwrap_or(0);
    let passed = ov.get_u64("passed").unwrap_or(0);
    let failed = ov.get_u64("failed").unwrap_or(0);
    let mut m = String::new();
    m.push_str("# HELP aegis_lab_client_online Whether AEGIS-LAB-CLIENT reported within 180s.\n");
    m.push_str("# TYPE aegis_lab_client_online gauge\n");
    m.push_str(&format!("aegis_lab_client_online {online}\n"));
    m.push_str("# TYPE aegis_lab_tests_total counter\n");
    m.push_str(&format!("aegis_lab_tests_total{{result=\"pass\"}} {passed}\n"));
    m.push_str(&format!("aegis_lab_tests_total{{result=\"fail\"}} {failed}\n"));
    m.push_str(&format!("aegis_lab_results_stored {total}\n"));
    if let Some(checks) = ov.get("checks") {
        for cat in ["gateway", "internet", "dns", "https", "isolation", "firewall", "nat", "dhcp"] {
            if let Some(c) = checks.get(cat) {
                let st = c.get_str("status").unwrap_or("no_data");
                let up = if st == "pass" || st == "blocked" { 1 } else { 0 };
                let lat = gf(c, "latency_ms");
                let loss = gf(c, "packet_loss_pct");
                m.push_str(&format!("aegis_lab_check_up{{check=\"{cat}\"}} {up}\n"));
                m.push_str(&format!("aegis_lab_check_latency_ms{{check=\"{cat}\"}} {lat:.2}\n"));
                m.push_str(&format!("aegis_lab_check_packet_loss_pct{{check=\"{cat}\"}} {loss:.2}\n"));
            }
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_export_has_header() {
        let csv = export_csv();
        assert!(csv.starts_with("timestamp_epoch,test_id,category,status,"));
    }

    #[test]
    fn prometheus_metrics_contain_online_gauge() {
        let m = prometheus_metrics();
        assert!(m.contains("aegis_lab_client_online "));
        assert!(m.contains("aegis_lab_check_up{check=\"internet\"}"));
    }

    #[test]
    fn verify_rejects_short_or_missing_token() {
        assert!(!verify_ingest_token("short"));
        assert!(!verify_ingest_token(""));
    }
}
