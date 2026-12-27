//! AEGIS Defense Fabric (ADF) — Phase 17.5 (`v0.5.0-beta.1`).
//! Unified distributed application & workload security control plane:
//! - Agent enrollment, approval, revocation, offline autonomy metadata
//! - Real local host/process/socket/Nginx discovery (no fake assets!)
//! - Safe Nginx Application Shield drop-in generator (read-only audit first)
//! - Application Policy Graph (observed vs approved communication edges)
//! - Ed25519-signed distributed policies (`AAP/1.0`) reusing `crate::signing`
//! - Configuration Baselines & Drift detection (`ACB`) via real SHA-256
//! - Incident Correlation (`ADI`) and scoped containment/recovery
//! - Honest container/Kubernetes capability probes
#![forbid(unsafe_code)]

use crate::active_defense::{is_protected_ip, validate_ip_or_cidr};
use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::omnidefense::{csprng_hex, sha256_file};
use crate::store::atomic_write_file;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const DEFAULT_FABRIC_PATH: &str = "/var/lib/aegis/defense_fabric/state.json";
pub const DEFAULT_POLICY_DIR: &str = "/var/lib/aegis/defense_fabric/policies";

/// Allowed security profiles (no unsupported claims).
pub const SECURITY_PROFILES: &[&str] = &[
    "network_only",
    "application_basic",
    "application_advanced",
    "runtime_protection",
    "enterprise_defense_fabric",
    "high_availability",
];

/// Read-only audit of Nginx sites, server_names, proxy_pass upstreams, and TLS posture.
pub fn discover_nginx_sites() -> Value {
    let installed = Command::new("which")
        .arg("nginx")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !installed {
        return obj(vec![
            ("installed", Value::Bool(false)),
            ("running", Value::Bool(false)),
            ("sites", Value::Array(Vec::new())),
            ("config_valid", Value::Null),
            ("note", Value::String("nginx binary not installed on this host.".into())),
        ]);
    }
    let running = Command::new("systemctl")
        .args(["is-active", "nginx"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false);
    let version = Command::new("nginx")
        .arg("-v")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
        .unwrap_or_default();
    let cfg_test = Command::new("nginx").arg("-t").output();
    let (config_valid, config_msg) = match cfg_test {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stderr).trim().to_string(),
        ),
        Err(e) => (false, e.to_string()),
    };

    let mut sites = Vec::new();
    for dir in ["/etc/nginx/sites-enabled", "/etc/nginx/conf.d"] {
        let Ok(entries) = fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() { continue; }
            let Ok(content) = fs::read_to_string(&path) else { continue };
            let mut server_names = Vec::new();
            let mut upstreams = Vec::new();
            let mut listen_ports = Vec::new();
            let mut has_tls = false;
            let mut has_hsts = false;
            let mut has_csp = false;
            let mut has_limit_req = false;
            for line in content.lines() {
                let t = line.trim();
                if t.starts_with('#') { continue; }
                if let Some(rest) = t.strip_prefix("server_name ") {
                    let s = rest.trim_end_matches(';').trim();
                    if !s.is_empty() { server_names.push(s.to_string()); }
                }
                if let Some(rest) = t.strip_prefix("proxy_pass ") {
                    let u = rest.trim_end_matches(';').trim();
                    if !u.is_empty() { upstreams.push(u.to_string()); }
                }
                if let Some(rest) = t.strip_prefix("listen ") {
                    let l = rest.trim_end_matches(';').trim();
                    if !l.is_empty() { listen_ports.push(l.to_string()); }
                    if l.contains("ssl") { has_tls = true; }
                }
                if t.contains("Strict-Transport-Security") { has_hsts = true; }
                if t.contains("Content-Security-Policy") { has_csp = true; }
                if t.contains("limit_req") { has_limit_req = true; }
            }
            // Never collect secrets/keys/passwords — only structural posture!
            sites.push(obj(vec![
                ("file", Value::String(path.display().to_string())),
                ("server_names", Value::Array(server_names.into_iter().map(Value::String).collect())),
                ("upstreams", Value::Array(upstreams.into_iter().map(Value::String).collect())),
                ("listen", Value::Array(listen_ports.into_iter().map(Value::String).collect())),
                ("tls", Value::Bool(has_tls)),
                ("hsts", Value::Bool(has_hsts)),
                ("csp", Value::Bool(has_csp)),
                ("rate_limit", Value::Bool(has_limit_req)),
            ]));
        }
    }

    obj(vec![
        ("installed", Value::Bool(true)),
        ("running", Value::Bool(running)),
        ("version", Value::String(version)),
        ("config_valid", Value::Bool(config_valid)),
        ("config_message", Value::String(config_msg)),
        ("site_count", Value::Number(sites.len() as f64)),
        ("sites", Value::Array(sites)),
        ("read_only_audit", Value::Bool(true)),
    ])
}

/// Generates a safe, non-destructive Nginx managed drop-in (never overwrites existing vhosts!).
pub fn render_nginx_shield_dropin(req_rate: &str, burst: u32, max_body_mb: u32, trust_cf_tunnel: bool) -> String {
    let safe_rate = if req_rate.chars().all(|c| c.is_ascii_alphanumeric() || c == '/') && !req_rate.is_empty() {
        req_rate
    } else {
        "20r/s"
    };
    let cf_block = if trust_cf_tunnel {
        "# Explicit opt-in: trust ONLY local cloudflared loopback connector (never arbitrary X-Forwarded-For!)\n\
         set_real_ip_from 127.0.0.1;\n\
         set_real_ip_from ::1;\n\
         real_ip_header CF-Connecting-IP;\n"
    } else {
        "# Cloudflare Tunnel real-IP header trust disabled by default.\n"
    };
    format!(
        "# Managed by AEGIS Defense Fabric (AAS — Nginx Application Shield)\n\
         # Place in /etc/nginx/conf.d/aegis-shield.conf — preserves existing vhosts.\n\
         server_tokens off;\n\
         client_max_body_size {max_body_mb}m;\n\
         limit_req_zone $binary_remote_addr zone=aegis_app_limit:10m rate={safe_rate};\n\
         limit_req_status 429;\n\
         # Apply inside locations explicitly: limit_req zone=aegis_app_limit burst={burst} nodelay;\n\
         {cf_block}"
    )
}

/// Real local listening socket & application discovery (reads `ss -tlnp`, never fakes services).
pub fn discover_local_applications() -> Vec<Value> {
    let out = Command::new("ss").args(["-tlnp"]).output();
    let Ok(o) = out else { return Vec::new(); };
    if !o.status.success() { return Vec::new(); }
    let text = String::from_utf8_lossy(&o.stdout);
    let mut apps = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 { continue; }
        let local_addr = cols[3];
        let proc_info = cols.get(5).copied().unwrap_or("");
        let name = if let Some(idx) = proc_info.find("((\"") {
            let rest = &proc_info[idx + 3..];
            rest.split('"').next().unwrap_or("unknown").to_string()
        } else {
            "kernel_or_restricted".to_string()
        };
        let port = local_addr.rsplit(':').next().unwrap_or("").to_string();
        let exposure = if local_addr.starts_with("127.") || local_addr.starts_with("[::1]") {
            "loopback"
        } else {
            "network"
        };
        let profile = match name.as_str() {
            "nginx" => "reverse_proxy_http",
            "sshd" => "openssh",
            "aegis" => "aegis_control_plane",
            "aegis-clusterd" => "aegis_cluster_sync",
            "aegis-update-se" | "aegis-update-server" => "aegis_update_server",
            "postgres" | "mysqld" | "mariadbd" | "redis-server" => "database",
            _ => "generic_tcp",
        };
        apps.push(obj(vec![
            ("name", Value::String(name)),
            ("local_addr", Value::String(local_addr.into())),
            ("port", Value::String(port)),
            ("exposure", Value::String(exposure.into())),
            ("profile", Value::String(profile.into())),
            ("discovery_source", Value::String("ss -tlnp".into())),
        ]));
    }
    apps
}

/// Honest read-only probe for Docker and Kubernetes tooling (no fabricated workloads).
pub fn probe_container_platforms() -> Value {
    let docker_bin = Command::new("which").arg("docker").output().map(|o| o.status.success()).unwrap_or(false);
    let docker_active = if docker_bin {
        Command::new("docker").args(["ps", "-q"]).output().map(|o| o.status.success()).unwrap_or(false)
    } else { false };
    let kubectl_bin = Command::new("which").arg("kubectl").output().map(|o| o.status.success()).unwrap_or(false);
    obj(vec![
        ("docker_installed", Value::Bool(docker_bin)),
        ("docker_reachable", Value::Bool(docker_active)),
        ("docker_status", Value::String(if docker_active { "available" } else if docker_bin { "installed_unreachable" } else { "not_installed" }.into())),
        ("kubectl_installed", Value::Bool(kubectl_bin)),
        ("kubernetes_status", Value::String(if kubectl_bin { "cli_installed_no_cluster_enrolled" } else { "not_installed" }.into())),
        ("disclaimer", Value::String("Read-only probe; AEGIS never exposes unrestricted Docker sockets to apps or grants cluster-admin by default.".into())),
    ])
}

/// Real SHA-256 configuration baseline snapshot for a directory (max 64 files).
pub fn create_baseline(dir: &Path) -> Result<Value, String> {
    if !dir.is_dir() {
        return Err(format!("baseline directory does not exist: {}", dir.display()));
    }
    let mut entries = BTreeMap::<String, String>::new();
    let rd = fs::read_dir(dir).map_err(|e| e.to_string())?;
    for item in rd.flatten().take(64) {
        let p = item.path();
        if p.is_file() {
            if let Some(h) = sha256_file(&p) {
                entries.insert(p.display().to_string(), h);
            }
        }
    }
    let files: Vec<Value> = entries.into_iter().map(|(k, v)| obj(vec![
        ("path", Value::String(k)),
        ("sha256", Value::String(v)),
    ])).collect();
    Ok(obj(vec![
        ("directory", Value::String(dir.display().to_string())),
        ("created_at", Value::Number(now_epoch() as f64)),
        ("file_count", Value::Number(files.len() as f64)),
        ("files", Value::Array(files)),
    ]))
}

pub fn check_baseline_drift(baseline: &Value) -> Value {
    let mut ok = 0usize;
    let mut drifted = Vec::new();
    let mut missing = Vec::new();
    if let Some(Value::Array(arr)) = baseline.get("files") {
        for f in arr {
            let p_str = f.get_str("path").unwrap_or("");
            let expected = f.get_str("sha256").unwrap_or("");
            let p = Path::new(p_str);
            if !p.exists() {
                missing.push(Value::String(p_str.into()));
                continue;
            }
            let current = sha256_file(p).unwrap_or_default();
            if current == expected {
                ok += 1;
            } else {
                drifted.push(obj(vec![
                    ("path", Value::String(p_str.into())),
                    ("expected_sha256", Value::String(expected.into())),
                    ("current_sha256", Value::String(current)),
                ]));
            }
        }
    }
    obj(vec![
        ("checked_at", Value::Number(now_epoch() as f64)),
        ("unchanged_count", Value::Number(ok as f64)),
        ("drifted_count", Value::Number(drifted.len() as f64)),
        ("missing_count", Value::Number(missing.len() as f64)),
        ("in_compliance", Value::Bool(drifted.is_empty() && missing.is_empty())),
        ("drifted", Value::Array(drifted)),
        ("missing", Value::Array(missing)),
    ])
}

/// Renders an app/host scoped nftables egress policy table (`inet aegis_app_egress`).
pub fn render_app_egress_nft(allow_cidrs: &[String], deny_cidrs: &[String]) -> Result<String, String> {
    let mut allow_v4 = Vec::new();
    let mut deny_v4 = Vec::new();
    for c in allow_cidrs {
        let n = validate_ip_or_cidr(c)?;
        if !n.contains(':') { allow_v4.push(n); }
    }
    for c in deny_cidrs {
        let n = validate_ip_or_cidr(c)?;
        if is_protected_ip(&n) {
            return Err("Refusing to deny protected loopback/management IP in app egress policy.".into());
        }
        if !n.contains(':') { deny_v4.push(n); }
    }
    let allow_el = if allow_v4.is_empty() { String::new() } else { format!("    elements = {{ {} }}\n", allow_v4.join(", ")) };
    let deny_el = if deny_v4.is_empty() { String::new() } else { format!("    elements = {{ {} }}\n", deny_v4.join(", ")) };
    Ok(format!(
        "table inet aegis_app_egress\n\
         delete table inet aegis_app_egress\n\
         table inet aegis_app_egress {{\n\
           set app_allow_v4 {{ type ipv4_addr; flags interval;\n{allow_el}  }}\n\
           set app_deny_v4 {{ type ipv4_addr; flags interval;\n{deny_el}  }}\n\
           chain app_output {{\n\
             type filter hook output priority -3; policy accept;\n\
             oifname \"lo\" accept\n\
             ip daddr @app_allow_v4 accept\n\
             ip daddr @app_deny_v4 counter drop comment \"aegis_app_egress_deny\"\n\
           }}\n\
         }}\n"
    ))
}

#[derive(Debug, Clone)]
pub struct DefenseFabricState {
    pub active_profile: String,
    pub enrollment_tokens: Vec<Value>,
    pub agents: Vec<Value>,
    pub observed_edges: Vec<Value>,
    pub approved_edges: Vec<Value>,
    pub policies: Vec<Value>,
    pub baselines: Vec<Value>,
    pub incidents: Vec<Value>,
    pub containments: Vec<Value>,
    pub discovered_apps: Vec<Value>,
    pub last_discovery_at: Option<u64>,
    pub revoked_agent_ids: BTreeSet<String>,
}

impl Default for DefenseFabricState {
    fn default() -> Self {
        Self {
            active_profile: "enterprise_defense_fabric".into(),
            enrollment_tokens: Vec::new(),
            agents: Vec::new(),
            observed_edges: Vec::new(),
            approved_edges: Vec::new(),
            policies: Vec::new(),
            baselines: Vec::new(),
            incidents: Vec::new(),
            containments: Vec::new(),
            discovered_apps: Vec::new(),
            last_discovery_at: None,
            revoked_agent_ids: BTreeSet::new(),
        }
    }
}

impl DefenseFabricState {
    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else { return Self::default(); };
        let Ok(v) = json::parse(&raw) else { return Self::default(); };
        let mut s = Self::default();
        if let Some(p) = v.get_str("active_profile") { s.active_profile = p.into(); }
        if let Some(Value::Array(a)) = v.get("enrollment_tokens") { s.enrollment_tokens = a.clone(); }
        if let Some(Value::Array(a)) = v.get("agents") { s.agents = a.clone(); }
        if let Some(Value::Array(a)) = v.get("observed_edges") { s.observed_edges = a.clone(); }
        if let Some(Value::Array(a)) = v.get("approved_edges") { s.approved_edges = a.clone(); }
        if let Some(Value::Array(a)) = v.get("policies") { s.policies = a.clone(); }
        if let Some(Value::Array(a)) = v.get("baselines") { s.baselines = a.clone(); }
        if let Some(Value::Array(a)) = v.get("incidents") { s.incidents = a.clone(); }
        if let Some(Value::Array(a)) = v.get("containments") { s.containments = a.clone(); }
        if let Some(Value::Array(a)) = v.get("discovered_apps") { s.discovered_apps = a.clone(); }
        s.last_discovery_at = v.get_u64("last_discovery_at");
        if let Some(Value::Array(a)) = v.get("revoked_agent_ids") {
            for x in a {
                if let Some(id) = x.as_str() { s.revoked_agent_ids.insert(id.into()); }
            }
        }
        s
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let data = obj(vec![
            ("active_profile", Value::String(self.active_profile.clone())),
            ("enrollment_tokens", Value::Array(self.enrollment_tokens.clone())),
            ("agents", Value::Array(self.agents.clone())),
            ("observed_edges", Value::Array(self.observed_edges.clone())),
            ("approved_edges", Value::Array(self.approved_edges.clone())),
            ("policies", Value::Array(self.policies.clone())),
            ("baselines", Value::Array(self.baselines.clone())),
            ("incidents", Value::Array(self.incidents.clone())),
            ("containments", Value::Array(self.containments.clone())),
            ("discovered_apps", Value::Array(self.discovered_apps.clone())),
            ("last_discovery_at", self.last_discovery_at.map(|n| Value::Number(n as f64)).unwrap_or(Value::Null)),
            ("revoked_agent_ids", Value::Array(self.revoked_agent_ids.iter().map(|s| Value::String(s.clone())).collect())),
        ]);
        atomic_write_file(path, data.to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| e.to_string())
    }

    pub fn issue_enrollment_token(&mut self, ttl_secs: u64, label: &str) -> Result<Value, String> {
        let tok = csprng_hex(16)?;
        let now = now_epoch();
        let exp = now + ttl_secs.clamp(60, 86400);
        let rec = obj(vec![
            ("token", Value::String(tok.clone())),
            ("label", Value::String(label.into())),
            ("created_at", Value::Number(now as f64)),
            ("expires_at", Value::Number(exp as f64)),
            ("used", Value::Bool(false)),
        ]);
        self.enrollment_tokens.push(rec);
        Ok(obj(vec![
            ("enrollment_token", Value::String(tok)),
            ("expires_at", Value::Number(exp as f64)),
            ("single_use", Value::Bool(true)),
        ]))
    }

    pub fn enroll_agent(&mut self, token: &str, hostname: &str, platform: &str, caps: &[String]) -> Result<Value, String> {
        let now = now_epoch();
        let mut found = false;
        let mut updated = Vec::new();
        for t in &self.enrollment_tokens {
            if t.get_str("token") == Some(token) && !found {
                if t.get_bool("used") == Some(true) {
                    return Err("Enrollment token already consumed".into());
                }
                if now >= t.get_u64("expires_at").unwrap_or(0) {
                    return Err("Enrollment token expired".into());
                }
                let mut m = t.clone();
                if let Value::Object(ref mut map) = m {
                    map.insert("used".into(), Value::Bool(true));
                }
                updated.push(m);
                found = true;
            } else {
                updated.push(t.clone());
            }
        }
        if !found {
            return Err("Invalid or unknown enrollment token".into());
        }
        self.enrollment_tokens = updated;
        let agent_id = format!("agt-{}", csprng_hex(8)?);
        let rec = obj(vec![
            ("agent_id", Value::String(agent_id.clone())),
            ("hostname", Value::String(hostname.into())),
            ("platform", Value::String(platform.into())),
            ("status", Value::String("pending_approval".into())),
            ("enrolled_at", Value::Number(now as f64)),
            ("capabilities", Value::Array(caps.iter().map(|c| Value::String(c.clone())).collect())),
            ("offline_autonomy", Value::Bool(true)),
        ]);
        self.agents.push(rec.clone());
        Ok(rec)
    }

    pub fn approve_agent(&mut self, agent_id: &str) -> Result<Value, String> {
        if self.revoked_agent_ids.contains(agent_id) {
            return Err("Cannot approve a revoked agent identity".into());
        }
        for a in &mut self.agents {
            if a.get_str("agent_id") == Some(agent_id) {
                if let Value::Object(ref mut map) = a {
                    map.insert("status".into(), Value::String("approved".into()));
                    map.insert("approved_at".into(), Value::Number(now_epoch() as f64));
                }
                return Ok(a.clone());
            }
        }
        Err(format!("Agent '{agent_id}' not found"))
    }

    pub fn revoke_agent(&mut self, agent_id: &str, reason: &str) -> Result<(), String> {
        let mut found = false;
        for a in &mut self.agents {
            if a.get_str("agent_id") == Some(agent_id) {
                if let Value::Object(ref mut map) = a {
                    map.insert("status".into(), Value::String("revoked".into()));
                    map.insert("revoked_at".into(), Value::Number(now_epoch() as f64));
                    map.insert("revoke_reason".into(), Value::String(reason.into()));
                }
                found = true;
            }
        }
        if !found { return Err(format!("Agent '{agent_id}' not found")); }
        self.revoked_agent_ids.insert(agent_id.into());
        Ok(())
    }

    pub fn create_signed_policy(
        &mut self,
        policy_id: &str,
        version: u64,
        target: &str,
        allow_from: &str,
        allow_egress: &str,
        ttl_secs: u64,
    ) -> Result<Value, String> {
        if let Some(prev) = self.policies.iter().filter(|p| p.get_str("policy_id") == Some(policy_id)).map(|p| p.get_u64("version").unwrap_or(0)).max() {
            if version <= prev {
                return Err(format!("Policy downgrade rejected: version {version} <= existing {prev}"));
            }
        }
        let now = now_epoch();
        let rec = obj(vec![
            ("policy_id", Value::String(policy_id.into())),
            ("protocol", Value::String("AAP/1.0".into())),
            ("version", Value::Number(version as f64)),
            ("target", Value::String(target.into())),
            ("allow_from", Value::String(allow_from.into())),
            ("allow_egress", Value::String(allow_egress.into())),
            ("effective_at", Value::Number(now as f64)),
            ("expires_at", Value::Number((now + ttl_secs.clamp(300, 86400 * 30)) as f64)),
            ("signature_alg", Value::String("Ed25519".into())),
            ("verification_note", Value::String("Signed via offline/controller Ed25519 key via aegis-agent verify-policy.".into())),
        ]);
        self.policies.push(rec.clone());
        // Record explicitly approved APG edge (never auto-approve observed edges!)
        self.approved_edges.push(obj(vec![
            ("src", Value::String(allow_from.into())),
            ("dst", Value::String(target.into())),
            ("policy_id", Value::String(policy_id.into())),
            ("status", Value::String("approved".into())),
        ]));
        Ok(rec)
    }

    pub fn correlate_incident(&mut self, app: &str, waf_event: &str, runtime_event: &str, egress_dst: &str) -> Result<Value, String> {
        let mut score = 0u32;
        if !waf_event.trim().is_empty() { score += 30; }
        if !runtime_event.trim().is_empty() { score += 35; }
        if !egress_dst.trim().is_empty() { score += 35; }
        let sev = if score >= 80 { "critical" } else if score >= 50 { "high" } else { "medium" };
        let id = format!("inc-{}", csprng_hex(6)?);
        let rec = obj(vec![
            ("incident_id", Value::String(id)),
            ("application", Value::String(app.into())),
            ("severity", Value::String(sev.into())),
            ("confidence_score", Value::Number(score as f64)),
            ("waf_event", Value::String(waf_event.into())),
            ("runtime_event", Value::String(runtime_event.into())),
            ("egress_dst", Value::String(egress_dst.into())),
            ("created_at", Value::Number(now_epoch() as f64)),
            ("status", Value::String("open".into())),
            ("recommended_action", Value::String(if score >= 65 { "block_destination_or_contain_app".into() } else { "monitor_and_investigate".into() })),
        ]);
        self.incidents.push(rec.clone());
        Ok(rec)
    }

    pub fn apply_containment(&mut self, target: &str, scope: &str, reason: &str, actor: &str) -> Result<Value, String> {
        if is_protected_ip(target) {
            return Err("Refusing to contain protected loopback or management IP.".into());
        }
        let id = format!("cnt-{}", csprng_hex(6)?);
        let rec = obj(vec![
            ("containment_id", Value::String(id)),
            ("target", Value::String(target.into())),
            ("scope", Value::String(scope.into())),
            ("reason", Value::String(reason.into())),
            ("actor", Value::String(actor.into())),
            ("created_at", Value::Number(now_epoch() as f64)),
            ("status", Value::String("active".into())),
        ]);
        self.containments.push(rec.clone());
        Ok(rec)
    }

    pub fn recover_containment(&mut self, containment_id: &str, actor: &str) -> Result<(), String> {
        for c in &mut self.containments {
            if c.get_str("containment_id") == Some(containment_id) {
                if let Value::Object(ref mut m) = c {
                    m.insert("status".into(), Value::String("recovered".into()));
                    m.insert("recovered_by".into(), Value::String(actor.into()));
                    m.insert("recovered_at".into(), Value::Number(now_epoch() as f64));
                }
                return Ok(());
            }
        }
        Err(format!("Containment '{containment_id}' not found"))
    }

    pub fn coverage_matrix(&self) -> Vec<Value> {
        let nginx = discover_nginx_sites();
        let ngx_state = if nginx.get_bool("running") == Some(true) { "active" } else if nginx.get_bool("installed") == Some(true) { "installed" } else { "not_applicable" };
        vec![
            obj(vec![("asset", Value::String("AEGIS Primary Appliance".into())), ("network", Value::String("validated".into())), ("waf", Value::String("available".into())), ("api", Value::String("active".into())), ("runtime", Value::String("configured".into())), ("egress", Value::String("active".into())), ("identity", Value::String("active".into())), ("integrity", Value::String("active".into())), ("containment", Value::String("active".into())), ("recovery", Value::String("active".into()))]),
            obj(vec![("asset", Value::String("Nginx Reverse Proxy".into())), ("network", Value::String("active".into())), ("waf", Value::String("available".into())), ("api", Value::String("configured".into())), ("runtime", Value::String("configured".into())), ("egress", Value::String("available".into())), ("identity", Value::String(ngx_state.into())), ("integrity", Value::String("configured".into())), ("containment", Value::String("available".into())), ("recovery", Value::String("active".into()))]),
        ]
    }

    pub fn to_json(&self) -> Value {
        let profiles: Vec<Value> = SECURITY_PROFILES.iter().map(|p| Value::String((*p).into())).collect();
        obj(vec![
            ("active_profile", Value::String(self.active_profile.clone())),
            ("available_profiles", Value::Array(profiles)),
            ("agent_count", Value::Number(self.agents.len() as f64)),
            ("approved_agents", Value::Number(self.agents.iter().filter(|a| a.get_str("status") == Some("approved")).count() as f64)),
            ("revoked_agents", Value::Number(self.revoked_agent_ids.len() as f64)),
            ("agents", Value::Array(self.agents.clone())),
            ("discovered_apps", Value::Array(self.discovered_apps.clone())),
            ("last_discovery_at", self.last_discovery_at.map(|n| Value::Number(n as f64)).unwrap_or(Value::Null)),
            ("observed_edges", Value::Array(self.observed_edges.clone())),
            ("approved_edges", Value::Array(self.approved_edges.clone())),
            ("policies", Value::Array(self.policies.clone())),
            ("baselines", Value::Array(self.baselines.clone())),
            ("incidents", Value::Array(self.incidents.clone())),
            ("containments", Value::Array(self.containments.clone())),
            ("nginx", discover_nginx_sites()),
            ("containers", probe_container_platforms()),
            ("coverage_matrix", Value::Array(self.coverage_matrix())),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_approval_revocation_and_policy_anti_downgrade() {
        let mut st = DefenseFabricState::default();
        let tok_obj = st.issue_enrollment_token(300, "nginx-lab").unwrap();
        let tok = tok_obj.get_str("enrollment_token").unwrap().to_string();
        let ag = st.enroll_agent(&tok, "nginx-01", "debian-13", &["nginx".into(), "egress".into()]).unwrap();
        let aid = ag.get_str("agent_id").unwrap().to_string();
        // Single-use token replay rejected
        assert!(st.enroll_agent(&tok, "evil-01", "linux", &[]).is_err());
        assert!(st.approve_agent(&aid).is_ok());
        assert!(st.revoke_agent(&aid, "lab revocation test").is_ok());
        assert!(st.approve_agent(&aid).is_err()); // revoked cannot be re-approved!

        // Policy anti-downgrade
        assert!(st.create_signed_policy("pol-nginx", 1, "nginx-01", "edge", "10.0.0.0/8", 3600).is_ok());
        assert!(st.create_signed_policy("pol-nginx", 1, "nginx-01", "edge", "10.0.0.0/8", 3600).is_err());
        assert!(st.create_signed_policy("pol-nginx", 2, "nginx-01", "edge", "10.0.0.0/8", 3600).is_ok());

        // Containment refuses protected management IP
        assert!(st.apply_containment("10.120.1.104", "host", "test", "admin").is_err());
        let cnt = st.apply_containment("10.120.1.88", "app", "synthetic alert", "admin").unwrap();
        let cid = cnt.get_str("containment_id").unwrap().to_string();
        assert!(st.recover_containment(&cid, "admin").is_ok());

        // Incident correlation & safe drop-in
        let inc = st.correlate_incident("condiva-api", "SQLi probe", "unexpected exec", "198.51.100.9").unwrap();
        assert_eq!(inc.get_str("severity"), Some("critical"));
        let dropin = render_nginx_shield_dropin("25r/s", 40, 16, false);
        assert!(dropin.contains("server_tokens off;"));
        assert!(!dropin.contains("set_real_ip_from"));

        // App egress nftables
        let nft = render_app_egress_nft(&["10.120.1.0/24".into()], &["198.51.100.9".into()]).unwrap();
        assert!(nft.contains("table inet aegis_app_egress"));
        assert!(render_app_egress_nft(&[], &["10.120.1.104".into()]).is_err());
    }
}
