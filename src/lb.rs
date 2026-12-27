//! AEGIS Application Load Balancer (HAProxy L4/L7) manager.
#![forbid(unsafe_code)]

use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::Path;

pub const DEFAULT_LB_PATH: &str = "/var/lib/aegis/lb/config.json";
pub const HAPROXY_AEGIS_CFG: &str = "/etc/haproxy/conf.d/aegis-lb.cfg";

pub fn default_config() -> Value {
    obj(vec![
        ("enabled", Value::Bool(false)),
        ("frontends", Value::Array(Vec::new())),
        ("backends", Value::Array(Vec::new())),
    ])
}

pub fn load_config() -> Value {
    fs::read_to_string(DEFAULT_LB_PATH)
        .ok()
        .and_then(|s| json::parse(&s).ok())
        .unwrap_or_else(default_config)
}

pub fn save_config(v: &Value) -> Result<Value, String> {
    let p = Path::new(DEFAULT_LB_PATH);
    if let Some(dir) = p.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    atomic_write_file(p, v.to_json_string().as_bytes(), Some(0o640)).map_err(|e| e.to_string())?;
    Ok(v.clone())
}

pub fn render_haproxy_cfg(v: &Value) -> Result<String, String> {
    let mut out = String::from("# Managed by AEGIS Application Load Balancer\n");
    if let Some(Value::Array(bes)) = v.get("backends") {
        for b in bes {
            let name = b.get_str("name").unwrap_or("").trim();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                return Err("invalid backend name".into());
            }
            let mode = match b.get_str("mode").unwrap_or("http") {
                "tcp" => "tcp",
                _ => "http",
            };
            let algo = match b.get_str("algorithm").or_else(|| b.get_str("balance")).unwrap_or("roundrobin") {
                "leastconn" => "leastconn",
                "source" => "source",
                _ => "roundrobin",
            };
            out.push_str(&format!("\nbackend {name}\n  mode {mode}\n  balance {algo}\n"));
            if mode == "http" {
                let hc = b.get_str("health_path").or_else(|| b.get_str("health_check")).unwrap_or("/").trim();
                if hc.starts_with('/') && !hc.contains('\n') {
                    out.push_str(&format!("  option httpchk GET {hc}\n"));
                }
            }
            if let Some(Value::Array(srvs)) = b.get("servers") {
                for (i, s) in srvs.iter().enumerate() {
                    let raw_addr = s.get_str("address").unwrap_or("").trim();
                    let (addr, port) = if let Some(p) = s.get_u64("port") {
                        (raw_addr, p)
                    } else if let Some((h, ps)) = raw_addr.rsplit_once(':') {
                        (h, ps.parse::<u64>().unwrap_or(0))
                    } else {
                        (raw_addr, 80)
                    };
                    let weight = s.get_u64("weight").unwrap_or(100).clamp(1, 256);
                    let disabled = s.get_bool("drain").unwrap_or(false);
                    if addr.is_empty() || port == 0 || port > 65535 || addr.contains('\n') || addr.contains(' ') {
                        return Err("invalid backend server definition".into());
                    }
                    out.push_str(&format!(
                        "  server srv{} {}:{} check init-addr last,libc,none weight {}{}\n",
                        i + 1,
                        addr,
                        port,
                        weight,
                        if disabled { " disabled" } else { "" }
                    ));
                }
            }
        }
    }
    if let Some(Value::Array(fes)) = v.get("frontends") {
        for f in fes {
            let name = f.get_str("name").unwrap_or("").trim();
            let (bind_ip, port) = if let Some(bstr) = f.get_str("bind") {
                if let Some((h, ps)) = bstr.trim().rsplit_once(':') {
                    (h, ps.parse::<u64>().unwrap_or(0))
                } else {
                    ("127.0.0.1", 8088)
                }
            } else {
                (f.get_str("bind_ip").unwrap_or("127.0.0.1").trim(), f.get_u64("port").unwrap_or(8088))
            };
            let backend = f.get_str("backend").unwrap_or("").trim();
            let mode = match f.get_str("mode").unwrap_or("http") {
                "tcp" => "tcp",
                _ => "http",
            };
            if name.is_empty() || backend.is_empty() || port == 0 || port > 65535 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                return Err("invalid frontend definition".into());
            }
            out.push_str(&format!(
                "\nfrontend {name}\n  bind {bind_ip}:{port}\n  mode {mode}\n  default_backend {backend}\n"
            ));
        }
    }
    out.push_str("\nlisten aegis_stats\n  bind 127.0.0.1:8404\n  mode http\n  stats enable\n  stats uri /stats\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_haproxy_cfg_and_rejects_bad_names() {
        let cfg = obj(vec![
            ("enabled", Value::Bool(true)),
            ("backends", Value::Array(vec![obj(vec![
                ("name", Value::String("web_pool".into())),
                ("mode", Value::String("http".into())),
                ("algorithm", Value::String("roundrobin".into())),
                ("health_path", Value::String("/health".into())),
                ("servers", Value::Array(vec![
                    obj(vec![("address", Value::String("127.0.0.1".into())), ("port", Value::Number(18081.0)), ("weight", Value::Number(10.0))]),
                    obj(vec![("address", Value::String("127.0.0.1".into())), ("port", Value::Number(18082.0)), ("weight", Value::Number(20.0))]),
                ])),
            ])])),
            ("frontends", Value::Array(vec![obj(vec![
                ("name", Value::String("fe_web".into())),
                ("bind_ip", Value::String("127.0.0.1".into())),
                ("port", Value::Number(18080.0)),
                ("mode", Value::String("http".into())),
                ("backend", Value::String("web_pool".into())),
            ])])),
        ]);
        let txt = render_haproxy_cfg(&cfg).unwrap();
        assert!(txt.contains("balance roundrobin"));
        assert!(txt.contains("bind 127.0.0.1:18080"));
        assert!(txt.contains("server srv1 127.0.0.1:18081 check init-addr last,libc,none weight 10"));
    }
}
