//! AEGIS Browser Shield Control Plane (Phase 17.6.3)
//!
//! Manages optional Manifest V3 browser extension enrollment, signed policy
//! delivery metadata, per-site exceptions, and revocation. Never collects
//! browsing history, passwords, or private page content. Pure safe Rust.

use crate::auth::now_epoch;
use crate::json::{obj, parse, Value};
use crate::omnidefense::csprng_hex;
use crate::store::atomic_write_file;
use std::fs;
use std::path::Path;

const STATE_FILE: &str = "/var/lib/aegis/browser_shield/state.json";

pub fn default_state() -> Value {
    obj(vec![
        ("policy_version", Value::Number(1.0)),
        ("enabled", Value::Bool(true)),
        ("cosmetic_filtering", Value::Bool(true)),
        ("popup_blocking", Value::Bool(true)),
        ("tracker_blocking", Value::Bool(true)),
        ("exceptions", Value::Array(Vec::new())),
        ("devices", Value::Array(Vec::new())),
        ("updated_epoch", Value::Number(now_epoch() as f64)),
    ])
}

pub fn load_state() -> Value {
    fs::read_to_string(STATE_FILE)
        .ok()
        .and_then(|s| parse(&s).ok())
        .unwrap_or_else(default_state)
}

pub fn save_state(st: &Value) -> Result<Value, String> {
    fs::create_dir_all("/var/lib/aegis/browser_shield").map_err(|e| e.to_string())?;
    let mut m = st.as_object().cloned().unwrap_or_default();
    let ver = st.get_u64("policy_version").unwrap_or(1);
    m.insert("policy_version".into(), Value::Number((ver + 1) as f64));
    m.insert("updated_epoch".into(), Value::Number(now_epoch() as f64));
    let out = Value::Object(m);
    atomic_write_file(Path::new(STATE_FILE), out.to_json_string().as_bytes(), Some(0o640)).map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn enroll_device(label: &str, browser: &str) -> Result<Value, String> {
    let mut st = load_state();
    let id = format!("bs_{}", csprng_hex(6)?);
    let rec = obj(vec![
        ("id", Value::String(id.clone())),
        ("label", Value::String(label.trim().chars().take(64).collect())),
        ("browser", Value::String(browser.trim().chars().take(32).collect())),
        ("status", Value::String("enrolled".into())),
        ("enrolled_epoch", Value::Number(now_epoch() as f64)),
        ("revoked", Value::Bool(false)),
    ]);
    if let Value::Object(ref mut m) = st {
        let mut arr = m.get("devices").and_then(|v| v.as_array()).map(|a| a.to_vec()).unwrap_or_default();
        arr.push(rec.clone());
        m.insert("devices".into(), Value::Array(arr));
    }
    let _ = save_state(&st)?;
    Ok(rec)
}

pub fn revoke_device(id: &str) -> Result<Value, String> {
    let mut st = load_state();
    let mut found = false;
    if let Value::Object(ref mut m) = st {
        if let Some(Value::Array(arr)) = m.get_mut("devices") {
            for d in arr.iter_mut() {
                if d.get_str("id") == Some(id) {
                    if let Value::Object(ref mut dm) = d {
                        dm.insert("revoked".into(), Value::Bool(true));
                        dm.insert("status".into(), Value::String("revoked".into()));
                        found = true;
                    }
                }
            }
        }
    }
    if !found { return Err("Device not found".into()); }
    save_state(&st)
}

pub fn overview_json() -> Value {
    obj(vec![
        ("state", load_state()),
        ("browsers", Value::Array(vec![
            obj(vec![("name", Value::String("Chromium / Chrome".into())), ("api", Value::String("Manifest V3".into())), ("status", Value::String("DEV_PACKAGE_READY".into()))]),
            obj(vec![("name", Value::String("Microsoft Edge".into())), ("api", Value::String("Manifest V3".into())), ("status", Value::String("DEV_PACKAGE_READY".into()))]),
            obj(vec![("name", Value::String("Mozilla Firefox".into())), ("api", Value::String("WebExtensions".into())), ("status", Value::String("SOURCE_READY_UNTESTED".into()))]),
            obj(vec![("name", Value::String("Apple Safari".into())), ("api", Value::String("Safari Web Ext".into())), ("status", Value::String("NOT_PACKAGED".into()))]),
        ])),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_state_has_privacy_enabled() {
        let s = default_state();
        assert_eq!(s.get_bool("cosmetic_filtering"), Some(true));
    }
}
