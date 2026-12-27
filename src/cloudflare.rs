//! Cloudflare Integration (Phase 17.3).
//! Least-privilege API Token & separate Tunnel Token stored in secrets.json (0600).
//! Never requires Global API Key; never leaks tokens in argv or API responses.
#![forbid(unsafe_code)]

use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct CloudflareConfig {
    pub enabled: bool,
    pub account_id: String,
    pub zone_id: String,
    pub tunnel_id: String,
    pub tunnel_hostname: String,
    pub tls_mode: String,
    pub sync_interval_secs: u64,
    pub gateway_enabled: bool,
    pub waf_enabled: bool,
    pub dns_sync_enabled: bool,
    pub zero_trust_enabled: bool,
    pub warp_enabled: bool,
    pub permissions_note: String,
    pub last_sync: Option<u64>,
    pub last_status: String,
    pub last_error: String,
    pub last_test_ok: Option<bool>,
}

impl Default for CloudflareConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            account_id: String::new(),
            zone_id: String::new(),
            tunnel_id: String::new(),
            tunnel_hostname: String::new(),
            tls_mode: "strict".into(),
            sync_interval_secs: 300,
            gateway_enabled: false,
            waf_enabled: false,
            dns_sync_enabled: false,
            zero_trust_enabled: false,
            warp_enabled: false,
            permissions_note: "Token de privilégio mínimo (Account:Read, Zone:Read, Tunnel:Read)".into(),
            last_sync: None,
            last_status: "unconfigured".into(),
            last_error: String::new(),
            last_test_ok: None,
        }
    }
}

impl CloudflareConfig {
    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(v) = json::parse(&raw) else {
            return Self::default();
        };
        let mut c = Self::default();
        if let Some(b) = v.get_bool("enabled") { c.enabled = b; }
        if let Some(s) = v.get_str("account_id") { c.account_id = s.into(); }
        if let Some(s) = v.get_str("zone_id") { c.zone_id = s.into(); }
        if let Some(s) = v.get_str("tunnel_id") { c.tunnel_id = s.into(); }
        if let Some(s) = v.get_str("tunnel_hostname") { c.tunnel_hostname = s.into(); }
        if let Some(s) = v.get_str("tls_mode") { c.tls_mode = s.into(); }
        if let Some(n) = v.get_u64("sync_interval_secs") { c.sync_interval_secs = n.clamp(30, 86400); }
        if let Some(b) = v.get_bool("gateway_enabled") { c.gateway_enabled = b; }
        if let Some(b) = v.get_bool("waf_enabled") { c.waf_enabled = b; }
        if let Some(b) = v.get_bool("dns_sync_enabled") { c.dns_sync_enabled = b; }
        if let Some(b) = v.get_bool("zero_trust_enabled") { c.zero_trust_enabled = b; }
        if let Some(b) = v.get_bool("warp_enabled") { c.warp_enabled = b; }
        if let Some(s) = v.get_str("permissions_note") { c.permissions_note = s.into(); }
        c.last_sync = v.get_u64("last_sync");
        if let Some(s) = v.get_str("last_status") { c.last_status = s.into(); }
        if let Some(s) = v.get_str("last_error") { c.last_error = s.into(); }
        c.last_test_ok = v.get_bool("last_test_ok");
        c
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        atomic_write_file(path, self.to_json(false, false).to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| e.to_string())
    }

    pub fn to_json(&self, has_token: bool, has_tunnel_token: bool) -> Value {
        obj(vec![
            ("enabled", Value::Bool(self.enabled)),
            ("account_id", Value::String(self.account_id.clone())),
            ("zone_id", Value::String(self.zone_id.clone())),
            ("tunnel_id", Value::String(self.tunnel_id.clone())),
            ("tunnel_hostname", Value::String(self.tunnel_hostname.clone())),
            ("tls_mode", Value::String(self.tls_mode.clone())),
            ("sync_interval_secs", Value::Number(self.sync_interval_secs as f64)),
            ("token_configured", Value::Bool(has_token)),
            ("tunnel_token_configured", Value::Bool(has_tunnel_token)),
            ("gateway_enabled", Value::Bool(self.gateway_enabled)),
            ("waf_enabled", Value::Bool(self.waf_enabled)),
            ("dns_sync_enabled", Value::Bool(self.dns_sync_enabled)),
            ("zero_trust_enabled", Value::Bool(self.zero_trust_enabled)),
            ("warp_enabled", Value::Bool(self.warp_enabled)),
            ("permissions_note", Value::String(self.permissions_note.clone())),
            ("last_sync", self.last_sync.map(|t| Value::Number(t as f64)).unwrap_or(Value::Null)),
            ("last_status", Value::String(self.last_status.clone())),
            ("last_error", Value::String(self.last_error.clone())),
            ("last_test_ok", self.last_test_ok.map(Value::Bool).unwrap_or(Value::Null)),
            ("connector", probe_cloudflared()),
            ("capabilities", Value::Array(vec![
                Value::String("dns".into()),
                Value::String("gateway".into()),
                Value::String("zero-trust".into()),
                Value::String("tunnel".into()),
                Value::String("access".into()),
                Value::String("waf".into()),
                Value::String("ip-lists".into()),
                Value::String("security-events".into()),
                Value::String("mesh-warp".into()),
            ])),
        ])
    }
}

fn cf_api_get(token: &str, url: &str) -> Result<String, String> {
    if token.trim().is_empty() || token.contains('\n') || token.contains('"') || token.contains('\r') {
        return Err("Token de API Cloudflare inválido".into());
    }
    if !url.starts_with("https://api.cloudflare.com/client/v4/") {
        return Err("Endpoint Cloudflare não permitido".into());
    }
    let mut child = Command::new("curl")
        .args(["-sS", "--max-time", "12", "-K", "-", url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl indisponível: {e}"))?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = writeln!(sin, "header = \"Authorization: Bearer {}\"", token.trim());
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn verify_token(token: &str) -> Result<String, String> {
    cf_api_get(token, "https://api.cloudflare.com/client/v4/user/tokens/verify")
}

pub fn discover_accounts(token: &str) -> Result<Value, String> {
    let raw = cf_api_get(token, "https://api.cloudflare.com/client/v4/accounts?per_page=25")?;
    json::parse(&raw).map_err(|e| format!("Resposta inválida da API Cloudflare: {e}"))
}

pub fn discover_zones(token: &str) -> Result<Value, String> {
    let raw = cf_api_get(token, "https://api.cloudflare.com/client/v4/zones?per_page=50")?;
    json::parse(&raw).map_err(|e| format!("Resposta inválida da API Cloudflare: {e}"))
}

pub fn list_tunnels(token: &str, account_id: &str) -> Result<Value, String> {
    let acct = account_id.trim();
    if acct.is_empty() || !acct.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("Account ID inválido ou ausente".into());
    }
    let url = format!("https://api.cloudflare.com/client/v4/accounts/{acct}/cfd_tunnel?is_deleted=false");
    let raw = cf_api_get(token, &url)?;
    json::parse(&raw).map_err(|e| format!("Resposta inválida da API Cloudflare: {e}"))
}

pub fn probe_cloudflared() -> Value {
    let installed = Command::new("which").arg("cloudflared").output().map(|o| o.status.success()).unwrap_or(false);
    let version = if installed {
        Command::new("cloudflared").arg("--version").output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let service_state = Command::new("systemctl").args(["is-active", "cloudflared"]).output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "not-installed".into());
    let logs = if installed {
        Command::new("journalctl").args(["-u", "cloudflared", "-n", "30", "--no-pager"]).output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let warp_installed = Command::new("which").arg("warp-cli").output().map(|o| o.status.success()).unwrap_or(false);
    obj(vec![
        ("installed", Value::Bool(installed)),
        ("version", Value::String(version)),
        ("service_state", Value::String(service_state)),
        ("warp_cli_installed", Value::Bool(warp_installed)),
        ("logs", Value::String(logs)),
    ])
}

pub fn connector_control(action: &str) -> Result<Value, String> {
    if !matches!(action, "start" | "stop" | "restart" | "status") {
        return Err("Ação inválida (use start|stop|restart|status)".into());
    }
    if action == "status" {
        return Ok(probe_cloudflared());
    }
    let installed = Command::new("which").arg("cloudflared").output().map(|o| o.status.success()).unwrap_or(false);
    if !installed {
        return Err("Binário cloudflared não instalado neste appliance. Use o assistente de instalação local.".into());
    }
    let out = Command::new("systemctl").args([action, "cloudflared"]).output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(probe_cloudflared())
}

pub fn default_cloudflare_config_path() -> PathBuf {
    PathBuf::from("/var/lib/aegis/cloudflare/config.json")
}
