//! AEGIS Content Shield — Network-Wide Content Protection Profiles (Phase 17.6.3)
//!
//! Coordinates DNS Shield categories + policy transparency. Explicitly exposes
//! limitations (no arbitrary HTML/same-origin ad stripping via DNS; no mandatory
//! HTTPS interception). Pure safe Rust.

use crate::auth::now_epoch;
use crate::json::{obj, parse, Value};
use crate::store::atomic_write_file;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const CFG_FILE: &str = "/var/lib/aegis/content_shield/config.json";

pub fn profiles() -> Vec<Value> {
    vec![
        obj(vec![
            ("id", Value::String("essential".into())),
            ("name", Value::String("Essential".into())),
            ("description", Value::String("Malware, phishing e bloqueio básico de anúncios.".into())),
            ("categories", Value::Array(vec![Value::String("malware".into()), Value::String("phishing".into()), Value::String("ads".into())])),
        ]),
        obj(vec![
            ("id", Value::String("balanced".into())),
            ("name", Value::String("Balanced".into())),
            ("description", Value::String("Anúncios, rastreadores, redirecionamentos e telemetria indesejada.".into())),
            ("categories", Value::Array(vec![Value::String("ads".into()), Value::String("tracking".into()), Value::String("malware".into()), Value::String("phishing".into()), Value::String("cryptomining".into())])),
        ]),
        obj(vec![
            ("id", Value::String("maximum_privacy".into())),
            ("name", Value::String("Maximum Privacy".into())),
            ("description", Value::String("Proteção estendida contra rastreamento, anúncios e túneis não autorizados.".into())),
            ("categories", Value::Array(vec![Value::String("ads".into()), Value::String("tracking".into()), Value::String("malware".into()), Value::String("phishing".into()), Value::String("cryptomining".into()), Value::String("tunnels".into())])),
        ]),
        obj(vec![
            ("id", Value::String("family".into())),
            ("name", Value::String("Family".into())),
            ("description", Value::String("Bloqueio de anúncios, malware, conteúdo adulto e apostas.".into())),
            ("categories", Value::Array(vec![Value::String("ads".into()), Value::String("tracking".into()), Value::String("malware".into()), Value::String("phishing".into()), Value::String("adult".into()), Value::String("gambling".into())])),
        ]),
        obj(vec![
            ("id", Value::String("enterprise".into())),
            ("name", Value::String("Enterprise".into())),
            ("description", Value::String("Políticas organizacionais, anti-túnel, malware e exceções auditadas.".into())),
            ("categories", Value::Array(vec![Value::String("ads".into()), Value::String("tracking".into()), Value::String("malware".into()), Value::String("phishing".into()), Value::String("cryptomining".into()), Value::String("tunnels".into()), Value::String("gambling".into())])),
        ]),
    ]
}

pub fn load_config() -> Value {
    fs::read_to_string(CFG_FILE)
        .ok()
        .and_then(|s| parse(&s).ok())
        .unwrap_or_else(|| obj(vec![
            ("active_profile", Value::String("balanced".into())),
            ("https_interception", Value::Bool(false)),
            ("updated_epoch", Value::Number(now_epoch() as f64)),
        ]))
}

/// Applies a Content Shield profile directly to DNS Shield categories (real enforcement linkage!).
pub fn apply_profile(profile_id: &str) -> Result<Value, String> {
    let pid = profile_id.trim();
    let prof = profiles().into_iter().find(|p| p.get_str("id") == Some(pid))
        .ok_or_else(|| format!("Unknown Content Shield profile '{pid}'"))?;
    let active_cats: Vec<String> = prof.get("categories")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();

    let mut dns_cfg = crate::dns_shield::load_config();
    if let Value::Object(ref mut m) = dns_cfg {
        let mut cmap = BTreeMap::new();
        for (cid, _, _) in crate::dns_shield::CATEGORIES {
            cmap.insert((*cid).to_string(), Value::Bool(active_cats.iter().any(|x| x == *cid)));
        }
        m.insert("categories".into(), Value::Object(cmap));
    }
    let saved_dns = crate::dns_shield::save_config(&dns_cfg)?;

    fs::create_dir_all("/var/lib/aegis/content_shield").map_err(|e| e.to_string())?;
    let cfg = obj(vec![
        ("active_profile", Value::String(pid.into())),
        ("https_interception", Value::Bool(false)),
        ("updated_epoch", Value::Number(now_epoch() as f64)),
    ]);
    atomic_write_file(Path::new(CFG_FILE), cfg.to_json_string().as_bytes(), Some(0o640)).map_err(|e| e.to_string())?;
    Ok(obj(vec![("content_shield", cfg), ("dns_shield", saved_dns)]))
}

pub fn overview_json() -> Value {
    obj(vec![
        ("config", load_config()),
        ("profiles", Value::Array(profiles())),
        ("dns_shield_stats", crate::dns_shield::live_stats()),
        ("limitations", Value::Array(vec![
            Value::String("DNS filtering cannot strip same-origin HTML/JS ads (use Browser Shield extension).".into()),
            Value::String("No universal YouTube/encrypted-app ad blocking claimed.".into()),
            Value::String("Mandatory HTTPS interception is disabled by design.".into()),
        ])),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_five_profiles() {
        assert_eq!(profiles().len(), 5);
    }
}
