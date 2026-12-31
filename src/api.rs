//! Control-plane HTTP server & `/api/v1` router with auth, CSRF, RBAC, audit,
//! live Linux telemetry, firewall rollback workflow, DNS Intelligence SSE, and AI.

use crate::agl;
use crate::ai::{self, AiConfig, AiMode, AiProposal, AiProvider};
use crate::audit::AuditLog;
use crate::auth::{csprng_hex, now_epoch, AuthManager, Role, Session};
use crate::dns::{DnsAction, DnsFeed, DnsPolicyRule};
use crate::dns_intel::{run_evaluation_and_benchmark, DnsIntelEngine};
use crate::firewall::{FirewallEngine, DEFAULT_CONFIRM_SECS};
use crate::ipc;
use crate::json::{self, obj, Value};
use crate::network::{discover_interfaces, DhcpPool, StaticRoute, ZoneConfig};
use crate::openapi::openapi_spec;
use crate::policy::{FirewallPolicy, NatRule, PolicyRule};
use crate::store::ConfigStore;
use crate::tls::TlsManager;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_HTTP_BYTES: usize = 256 * 1024;
pub const DASHBOARD_HTML: &str = include_str!("../web/dist/index.html");
pub const DASHBOARD_JS: &[u8] = include_bytes!("../web/dist/assets/app.js");
pub const DASHBOARD_CSS: &[u8] = include_bytes!("../web/dist/assets/style.css");
pub const FAVICON_SVG: &[u8] = b"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='8' fill='#0f172a'/><path d='M16 5l9 4v6c0 5.5-3.8 10.6-9 12-5.2-1.4-9-6.5-9-12V9l9-4z' fill='none' stroke='#0891b2' stroke-width='2.4'/><path d='M12 20l4-9 4 9M13.3 17.3h5.4' fill='none' stroke='#e2e8f0' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'/></svg>";

pub struct AppState {
    pub started_at: u64,
    pub version: &'static str,
    pub data_dir: PathBuf,
    pub apply_enabled: bool,
    pub fw_socket: Option<PathBuf>,
    pub dns_stats_file: PathBuf,
    pub store: ConfigStore,
    pub tls: TlsManager,
    pub audit: AuditLog,
    pub auth: AuthManager,
    pub fw_engine: FirewallEngine,
    pub policy: FirewallPolicy,
    pub zones: Vec<ZoneConfig>,
    pub interface_configs: Vec<crate::network::InterfaceConfig>,
    pub gateways: Vec<crate::network::GatewayConfig>,
    pub gateway_groups: Vec<crate::network::GatewayGroup>,
    pub routes: Vec<StaticRoute>,
    pub vlans: Vec<crate::network::VlanConfig>,
    pub bridges: Vec<crate::network::BridgeConfig>,
    pub bonds: Vec<crate::network::BondConfig>,
    pub vips: Vec<crate::network::VirtualIpConfig>,
    pub pbr_rules: Vec<crate::network::PbrRuleConfig>,
    pub dynamic_routing: crate::network::DynamicRoutingConfig,
    pub dhcp_pools: Vec<DhcpPool>,
    pub address_groups: Vec<(String, Vec<String>)>,
    pub dns_intel: DnsIntelEngine,
    pub ai_config: AiConfig,
    pub ai_proposals: Vec<AiProposal>,
    pub hyperlayer_monitor: crate::hyperlayer::MonitorState,
}

/// Periodic, read-only local link and VIP monitoring independent of provider I/O.
pub fn hyperlayer_interface_tick(state: &std::sync::Arc<std::sync::Mutex<AppState>>) {
    let (configured, vips) = {
        let Ok(st) = state.lock() else { return };
        let mut map = std::collections::BTreeMap::new();
        for i in &st.interface_configs {
            map.insert(i.name.clone(), (i.name.clone(), "link".into(), i.role.clone(), i.enabled));
        }
        for i in &st.vlans { map.insert(i.name.clone(), (i.name.clone(), "vlan".into(), i.role.clone(), i.enabled)); }
        for i in &st.bridges { map.insert(i.name.clone(), (i.name.clone(), "bridge".into(), String::new(), i.enabled)); }
        for i in &st.bonds { map.insert(i.name.clone(), (i.name.clone(), "bond".into(), String::new(), i.enabled)); }
        let configured: Vec<_> = map.into_values().collect();
        let vips: Vec<_> = st.vips.iter().map(|v| (v.id.clone(), v.interface.clone(), v.cidr.clone(), v.enabled)).collect();
        (configured, vips)
    };
    let live = crate::network::discover_interfaces();
    let sample = crate::hyperlayer::interface_inventory(&live, &configured, &vips, crate::auth::now_epoch());
    if let Ok(mut st) = state.lock() { st.hyperlayer_monitor.interface_sample = sample; }
}

/// Only the owner-authorized official Gemini endpoint receives an allowlisted
/// summary of selected layers. No response is used to change a policy.
pub fn hyperlayer_monitor_tick(state: &std::sync::Arc<std::sync::Mutex<AppState>>) {
    let now = crate::auth::now_epoch();
    let (cfg, key, selection, generation, users, tls_ok, socket, local_inventory) = {
        let Ok(mut st) = state.lock() else { return };
        if st.hyperlayer_monitor.config.layers.is_empty() || st.ai_config.mode == AiMode::Disabled {
            st.hyperlayer_monitor.run_state = "disabled".into(); return;
        }
        if st.ai_config.provider != AiProvider::Gemini || st.ai_config.endpoint != AiProvider::Gemini.default_endpoint()
            || st.ai_config.model.is_empty() {
            st.hyperlayer_monitor.run_state = "waiting_provider".into(); return;
        }
        if !st.hyperlayer_monitor.due(now) { return; }
        let Some(key) = st.ai_api_key() else {
            st.hyperlayer_monitor.run_state = "waiting_provider".into(); return;
        };
        if st.ai_config.tokens_used_est.saturating_add(4096) > st.ai_config.token_budget_daily {
            st.hyperlayer_monitor.run_state = "budget_paused".into(); return;
        }
        // Persist attempt before provider I/O: restart or settings edits cannot
        // cause an immediate repeat. No external I/O if persistence fails.
        if crate::store::atomic_write_file(&st.data_dir.join("hyperlayer-monitor-last-attempt"), now.to_string().as_bytes(), Some(0o600)).is_err() {
            st.hyperlayer_monitor.run_state = "storage_error".into(); return;
        }
        st.hyperlayer_monitor.running = true;
        st.hyperlayer_monitor.last_attempt = now;
        st.hyperlayer_monitor.run_state = "running".into();
        (st.ai_config.clone(), key, st.hyperlayer_monitor.config.layers.clone(),
         st.hyperlayer_monitor.generation, !st.auth.needs_setup(),
         st.data_dir.join("tls/server.crt").exists(), st.fw_socket.clone(), st.hyperlayer_monitor.interface_sample.clone())
    };
    let cs = crate::cluster::ClusterState::load_from(&crate::cluster::default_cluster_state_path());
    let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
    let pqc = crate::quantum::probe_capabilities();
    let kernel = socket.as_ref().and_then(|sock| crate::ipc::call_agent(sock, &obj(vec![
        ("op", Value::String("status".into())), ("correlation_id", Value::String("hyperlayer-monitor".into())),
    ])).ok()).and_then(|r| r.get("data").and_then(|d| d.get_bool("table_loaded")));
    let status = crate::hyperlayer::status_with_kernel(users, tls_ok,
        pqc.x25519_mlkem768 && pqc.ml_dsa_65 && pqc.ed25519, cs.quorum_ok,
        ti.blocked_ips.len() + ti.blocked_domains.len(), kernel);
    let context = crate::hyperlayer::monitor_evidence_with_inventory(&status, &selection, &local_inventory).to_json_string();
    let prompt = "Review the selected security layer states and diagnostic scores. List observations, unknowns, and recommended human verification by layer ID. Do not claim protection without evidence. Read-only analysis.";
    {
        let Ok(mut st) = state.lock() else { return };
        if st.hyperlayer_monitor.generation != generation || st.ai_config.mode == AiMode::Disabled
            || !st.ai_config.same_target(&cfg) || st.ai_config.model != cfg.model {
            st.hyperlayer_monitor.running = false; st.hyperlayer_monitor.run_state = "idle".into(); return;
        }
    }
    let start = std::time::Instant::now();
    let result = ai::chat(&cfg, Some(key.as_str()), prompt, &context);
    let elapsed = start.elapsed().as_millis() as u64;
    let Ok(mut st) = state.lock() else { return };
    st.hyperlayer_monitor.running = false;
    if st.hyperlayer_monitor.generation != generation || st.ai_config.mode == AiMode::Disabled
        || !st.ai_config.same_target(&cfg) || st.ai_config.model != cfg.model {
        st.hyperlayer_monitor.run_state = "idle".into(); return;
    }
    let (ok, reply) = match result {
        Ok(r) if !r.get_bool("injection_detected").unwrap_or(false) =>
            (true, r.get_str("reply").unwrap_or("").chars().take(12000).collect::<String>()),
        _ => (false, String::new()),
    };
    let tokens = ((context.len() + prompt.len() + reply.len()) / 4) as u64;
    st.ai_config.record_call(cfg.provider.as_str(), &cfg.model, elapsed, ok, "hyperlayer read-only monitor", tokens);
    st.hyperlayer_monitor.run_state = if ok { "completed" } else { "provider_error" }.into();
    st.hyperlayer_monitor.last_report = obj(vec![
        ("timestamp", Value::Number(crate::auth::now_epoch() as f64)),
        ("layers", Value::Array(selection.into_iter().map(Value::String).collect())),
        ("provider", Value::String(cfg.provider.as_str().into())),
        ("model", Value::String(cfg.model)),
        ("reply", Value::String(reply)),
        ("ok", Value::Bool(ok)),
    ]);
    st.audit.record("hyperlayer-monitor", "system", "system", "hyperlayer_monitor", "L1-L10",
        if ok { "ok" } else { "error" }, "read-only Gemini analysis; no policy changes");
}

impl AppState {
    pub fn new(data_dir: PathBuf, table_name: String, apply_enabled: bool) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let store = ConfigStore::new(&data_dir);
        let audit = AuditLog::new(data_dir.join("audit.jsonl"), 5000);
        let auth = AuthManager::load(&data_dir);
        let fw_engine = FirewallEngine::new(data_dir.join("firewall"), table_name);

        let mut policy = FirewallPolicy::default();
        let mut zones = vec![
            ZoneConfig {
                name: "wan".into(),
                interfaces: Vec::new(),
                description: "Untrusted external network".into(),
                allow_admin_access: false,
            },
            ZoneConfig {
                name: "lan".into(),
                interfaces: Vec::new(),
                description: "Internal trusted network".into(),
                allow_admin_access: true,
            },
            ZoneConfig {
                name: "dmz".into(),
                interfaces: Vec::new(),
                description: "Isolated services segment".into(),
                allow_admin_access: false,
            },
            ZoneConfig {
                name: "mgmt".into(),
                interfaces: Vec::new(),
                description: "Restricted management network".into(),
                allow_admin_access: true,
            },
        ];
        if let Ok(cfg) = store.load_config() {
            if let Some(p) = cfg.get("policy") {
                if let Ok(parsed) = FirewallPolicy::from_json(p) {
                    policy = parsed;
                }
            }
            if let Some(Value::Array(zarr)) = cfg.get("zones") {
                let mut loaded = Vec::new();
                for z in zarr {
                    if let Some(name) = z.get_str("name") {
                        let ifaces = z
                            .get("interfaces")
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default();
                        loaded.push(ZoneConfig {
                            name: name.into(),
                            interfaces: ifaces,
                            description: z.get_str("description").unwrap_or("").into(),
                            allow_admin_access: z.get_bool("allow_admin_access").unwrap_or(false),
                        });
                    }
                }
                if !loaded.is_empty() {
                    zones = loaded;
                }
            }
        }

        let mut ai_config = AiConfig::default();
        ai_config.mode = crate::dns_shield::load_ai_mode();
        if let Ok(sec) = store.load_secrets() {
            if let Some(record)=sec.get("ai_provider_settings") {
                if let Ok(saved)=ai_config.provider_patch(record) {
                    ai_config=saved;
                    ai_config.has_api_key=ai_config.scoped_key(record).is_some();
                }
            }
        }

        let fw_socket = std::env::var("AEGIS_FW_SOCKET")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let dns_stats_file = std::env::var("AEGIS_DNS_STATS_FILE")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("dns-live-stats.json"));
        let tls = TlsManager::new(&data_dir);
        let _ = tls.ensure_self_signed("aegis.local");

        let mut interface_configs = Vec::new();
        let mut gateways = Vec::new();
        let mut gateway_groups = Vec::new();
        let mut routes = Vec::new();
        let mut vlans = Vec::new();
        let mut bridges = Vec::new();
        let mut bonds = Vec::new();
        let mut vips = Vec::new();
        let mut pbr_rules = Vec::new();
        let mut dynamic_routing = crate::network::DynamicRoutingConfig::default();
        if let Ok(cfg) = store.load_config() {
            if let Some(Value::Array(arr)) = cfg.get("interface_configs") {
                for item in arr {
                    if let Ok(ic) = crate::network::InterfaceConfig::from_json(item) {
                        interface_configs.push(ic);
                    }
                }
            }
            if let Some(Value::Array(arr)) = cfg.get("gateways") {
                for item in arr {
                    if let Ok(gw) = crate::network::GatewayConfig::from_json(item) {
                        gateways.push(gw);
                    }
                }
            }
            if let Some(Value::Array(arr)) = cfg.get("gateway_groups") {
                for item in arr {
                    if let Ok(g) = crate::network::GatewayGroup::from_json(item) {
                        gateway_groups.push(g);
                    }
                }
            }
            if let Some(Value::Array(arr)) = cfg.get("routes") {
                for item in arr {
                    if let Ok(rt) = StaticRoute::from_json(item) {
                        routes.push(rt);
                    }
                }
            }
            if let Some(Value::Array(arr)) = cfg.get("vlans") {
                for item in arr {
                    if let Ok(v) = crate::network::VlanConfig::from_json(item) {
                        vlans.push(v);
                    }
                }
            }
            if let Some(Value::Array(arr)) = cfg.get("bridges") {
                for item in arr {
                    if let Ok(b) = crate::network::BridgeConfig::from_json(item) {
                        bridges.push(b);
                    }
                }
            }
            if let Some(Value::Array(arr)) = cfg.get("bonds") {
                for item in arr {
                    if let Ok(b) = crate::network::BondConfig::from_json(item) {
                        bonds.push(b);
                    }
                }
            }
            if let Some(Value::Array(arr)) = cfg.get("vips") {
                for item in arr {
                    if let Ok(v) = crate::network::VirtualIpConfig::from_json(item) {
                        vips.push(v);
                    }
                }
            }
            if let Some(Value::Array(arr)) = cfg.get("pbr_rules") {
                for item in arr {
                    if let Ok(p) = crate::network::PbrRuleConfig::from_json(item) {
                        pbr_rules.push(p);
                    }
                }
            }
            if let Some(dr) = cfg.get("dynamic_routing") {
                if let Ok(parsed) = crate::network::DynamicRoutingConfig::from_json(dr) {
                    dynamic_routing = parsed;
                }
            }
        }
        // Import installer-summary.json on first boot if interface_configs is empty
        if interface_configs.is_empty() {
            if let Ok(raw) = fs::read_to_string("/etc/aegis/installer-summary.json") {
                if let Ok(sum) = crate::json::parse(&raw) {
                    if let Some(lan_if) = sum.get_str("lan_interface").filter(|s| !s.is_empty()) {
                        let lan_cidr = sum.get_str("lan_cidr").unwrap_or("192.168.10.1/24").to_string();
                        if let Ok(ic) = crate::network::InterfaceConfig::from_json(&obj(vec![
                            ("name", Value::String(lan_if.into())),
                            ("display_name", Value::String("LAN / Management".into())),
                            ("role", Value::String("LAN".into())),
                            ("enabled", Value::Bool(true)),
                            ("ipv4_mode", Value::String("static".into())),
                            ("ipv4_addresses", Value::Array(vec![Value::String(lan_cidr)])),
                            ("reconciliation_state", Value::String("applied".into())),
                        ])) {
                            interface_configs.push(ic);
                        }
                    }
                    if let Some(wan_if) = sum.get_str("wan_interface").filter(|s| !s.is_empty()) {
                        if let Ok(ic) = crate::network::InterfaceConfig::from_json(&obj(vec![
                            ("name", Value::String(wan_if.into())),
                            ("display_name", Value::String("WAN".into())),
                            ("role", Value::String("WAN".into())),
                            ("enabled", Value::Bool(true)),
                            ("ipv4_mode", Value::String(sum.get_str("wan_mode").filter(|s| matches!(*s, "static" | "dhcp")).unwrap_or("dhcp").into())),
                            ("ipv4_addresses", Value::Array(sum.get_str("wan_cidr").filter(|s| !s.is_empty()).map(|s| vec![Value::String(s.into())]).unwrap_or_default())),
                            ("ipv4_gateway", Value::String(sum.get_str("wan_gateway").unwrap_or("").into())),
                            ("reconciliation_state", Value::String("applied".into())),
                        ])) {
                            interface_configs.push(ic);
                        }
                    }
                }
            }
        }

        let hyperlayer_monitor = crate::hyperlayer::MonitorState::load(&data_dir);
        Self {
            started_at: now_epoch(),
            version: crate::BUILD_VERSION,
            data_dir,
            apply_enabled,
            fw_socket,
            dns_stats_file,
            store,
            tls,
            audit,
            auth,
            fw_engine,
            policy,
            zones,
            interface_configs,
            gateways,
            gateway_groups,
            routes,
            vlans,
            bridges,
            bonds,
            vips,
            pbr_rules,
            dynamic_routing,
            dhcp_pools: Vec::new(),
            address_groups: Vec::new(),
            dns_intel: DnsIntelEngine::default(),
            ai_config,
            ai_proposals: Vec::new(),
            hyperlayer_monitor,
        }
    }

    pub fn persist_config(&self) {
        let mut root = self.store.load_config().unwrap_or_else(|_| obj(vec![]));
        let mut map = root.as_object().cloned().unwrap_or_default();
        let rev = map
            .get("revision")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            + 1;
        map.insert("revision".into(), Value::Number(rev as f64));
        map.insert("policy".into(), self.policy.to_json());
        map.insert(
            "zones".into(),
            Value::Array(self.zones.iter().map(|z| z.to_json()).collect()),
        );
        map.insert(
            "interface_configs".into(),
            Value::Array(self.interface_configs.iter().map(|i| i.to_json()).collect()),
        );
        map.insert(
            "gateways".into(),
            Value::Array(self.gateways.iter().map(|g| g.to_json()).collect()),
        );
        map.insert(
            "routes".into(),
            Value::Array(self.routes.iter().map(|r| r.to_json()).collect()),
        );
        map.insert("gateway_groups".into(), Value::Array(self.gateway_groups.iter().map(|g| g.to_json()).collect()));
        map.insert("vlans".into(), Value::Array(self.vlans.iter().map(|v| v.to_json()).collect()));
        map.insert("bridges".into(), Value::Array(self.bridges.iter().map(|b| b.to_json()).collect()));
        map.insert("bonds".into(), Value::Array(self.bonds.iter().map(|b| b.to_json()).collect()));
        map.insert("vips".into(), Value::Array(self.vips.iter().map(|v| v.to_json()).collect()));
        map.insert("pbr_rules".into(), Value::Array(self.pbr_rules.iter().map(|p| p.to_json()).collect()));
        map.insert("dynamic_routing".into(), self.dynamic_routing.to_json());
        root = Value::Object(map);
        let _ = self.store.save_config(&root);
    }

    pub fn ai_api_key(&self) -> Option<String> {
        let secrets=self.store.load_secrets().ok()?;
        self.ai_config.scoped_key(secrets.get("ai_provider_settings")?)
    }

    pub fn telemetry_json(&self) -> Value {
        let (mem_total_kb, mem_avail_kb) = read_meminfo();
        let uptime_secs = fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
            .unwrap_or(0.0);
        let loadavg = fs::read_to_string("/proc/loadavg")
            .ok()
            .map(|s| {
                s.split_whitespace()
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let disk_info = read_disk_usage("/");
        let ifaces = discover_interfaces();
        let total_rx: u64 = ifaces.iter().map(|i| i.rx_bytes).sum();
        let total_tx: u64 = ifaces.iter().map(|i| i.tx_bytes).sum();
        let nft_available = std::path::Path::new("/usr/sbin/nft").exists();
        let argon2_available = Command::new("which")
            .arg("argon2")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        obj(vec![
            ("version", Value::String(self.version.into())),
            ("uptime_secs", Value::Number(uptime_secs.round())),
            (
                "service_uptime_secs",
                Value::Number(now_epoch().saturating_sub(self.started_at) as f64),
            ),
            ("loadavg", Value::String(loadavg)),
            ("mem_total_kb", Value::Number(mem_total_kb as f64)),
            ("mem_available_kb", Value::Number(mem_avail_kb as f64)),
            ("disk", disk_info),
            ("rx_bytes_total", Value::Number(total_rx as f64)),
            ("tx_bytes_total", Value::Number(total_tx as f64)),
            ("interface_count", Value::Number(ifaces.len() as f64)),
            ("nft_available", Value::Bool(nft_available)),
            ("argon2_available", Value::Bool(argon2_available)),
            ("firewall_apply_enabled", Value::Bool(self.apply_enabled)),
            ("firewall_rules_count", Value::Number(self.policy.rules.len() as f64)),
            ("nat_rules_count", Value::Number(self.policy.nat_rules.len() as f64)),
            ("dns_queries_total", Value::Number(self.dns_intel.total_queries as f64)),
            ("dns_blocked_total", Value::Number(self.dns_intel.total_blocked as f64)),
            ("ai_provider", Value::String(self.ai_config.provider.as_str().into())),
            ("ai_mode", Value::String(self.ai_config.mode.as_str().into())),
            ("ai_available", Value::Bool(self.ai_config.available)),
            ("tls_configured", Value::Bool(self.tls.is_configured())),
            ("ipc_socket_configured", Value::Bool(self.fw_socket.is_some())),
            (
                "ipc_agent_reachable",
                Value::Bool(
                    self.fw_socket
                        .as_ref()
                        .map(|s| ipc::call_agent(s, &obj(vec![("op", Value::String("ping".into()))])).is_ok())
                        .unwrap_or(false),
                ),
            ),
        ])
    }
}

fn read_meminfo() -> (u64, u64) {
    let Ok(raw) = fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total = 0u64;
    let mut avail = 0u64;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    (total, avail)
}

fn read_disk_usage(mount: &str) -> Value {
    if let Ok(out) = Command::new("df").args(["-k", mount]).output() {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = txt.lines().nth(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 5 {
                    let total_kb: u64 = cols[1].parse().unwrap_or(0);
                    let used_kb: u64 = cols[2].parse().unwrap_or(0);
                    let avail_kb: u64 = cols[3].parse().unwrap_or(0);
                    return obj(vec![
                        ("total_kb", Value::Number(total_kb as f64)),
                        ("used_kb", Value::Number(used_kb as f64)),
                        ("avail_kb", Value::Number(avail_kb as f64)),
                        ("use_pct", Value::String(cols[4].into())),
                    ]);
                }
            }
        }
    }
    obj(vec![
        ("total_kb", Value::Number(0.0)),
        ("used_kb", Value::Number(0.0)),
        ("avail_kb", Value::Number(0.0)),
        ("use_pct", Value::String("unknown".into())),
    ])
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn parse_http(raw: &[u8]) -> Option<HttpRequest> {
    let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let full_target = parts.next()?;
    let (path, query) = full_target.split_once('?').unwrap_or((full_target, ""));
    let path = path.to_string();
    let query = query.to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = raw[header_end + 4..].to_vec();
    Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    Ok(())
}

fn json_resp(stream: &mut TcpStream, status: &str, val: &Value) -> std::io::Result<()> {
    let s = val.to_json_string();
    write_response(stream, status, "application/json; charset=utf-8", s.as_bytes(), &[])
}

fn extract_bearer_or_cookie(req: &HttpRequest) -> Option<String> {
    if let Some(auth) = req.headers.get("authorization") {
        if let Some(tok) = auth.strip_prefix("Bearer ") {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(cookie) = req.headers.get("cookie") {
        for part in cookie.split(';') {
            let kv = part.trim();
            if let Some(v) = kv.strip_prefix("aegis_session=") {
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn require_auth(
    state: &mut AppState,
    req: &HttpRequest,
    require_csrf: bool,
) -> Result<Session, (&'static str, Value)> {
    let tok = extract_bearer_or_cookie(req).ok_or_else(|| {
        (
            "401 Unauthorized",
            obj(vec![
                ("error", Value::String("authentication required".into())),
                ("code", Value::String("auth_required".into())),
            ]),
        )
    })?;
    let is_poll = req.headers.get("x-aegis-poll").map(|v| v == "1").unwrap_or(false);
    let sess = state.auth.validate_session_ex(&tok, !is_poll).ok_or_else(|| {
        (
            "401 Unauthorized",
            obj(vec![
                ("error", Value::String("invalid or expired session".into())),
                ("code", Value::String("session_expired".into())),
            ]),
        )
    })?;
    if require_csrf {
        // Reject cross-origin state-changing requests when Origin header is present.
        if let Some(origin) = req.headers.get("origin") {
            let host = req.headers.get("host").map(String::as_str).unwrap_or("");
            let origin_host = origin
                .strip_prefix("https://")
                .or_else(|| origin.strip_prefix("http://"))
                .unwrap_or(origin)
                .split('/')
                .next()
                .unwrap_or("");
            if !host.is_empty() && !origin_host.eq_ignore_ascii_case(host) {
                return Err((
                    "403 Forbidden",
                    obj(vec![
                        ("error", Value::String("cross-origin request rejected".into())),
                        ("code", Value::String("csrf_origin_mismatch".into())),
                    ]),
                ));
            }
        }
        let header_csrf = req.headers.get("x-csrf-token").map(|s| s.trim()).unwrap_or("");
        if header_csrf.is_empty() {
            return Err((
                "403 Forbidden",
                obj(vec![
                    ("error", Value::String("missing CSRF token".into())),
                    ("code", Value::String("csrf_missing".into())),
                ]),
            ));
        }
        if !constant_time_eq(header_csrf.as_bytes(), sess.csrf.as_bytes()) {
            return Err((
                "403 Forbidden",
                obj(vec![
                    ("error", Value::String("invalid CSRF token".into())),
                    ("code", Value::String("csrf_invalid".into())),
                ]),
            ));
        }
    }
    Ok(sess)
}

fn parse_body_json(req: &HttpRequest) -> Result<Value, String> {
    let text = std::str::from_utf8(&req.body).map_err(|_| "invalid UTF-8 body")?;
    if text.trim().is_empty() {
        return Ok(obj(vec![]));
    }
    json::parse(text).map_err(|e| e.to_string())
}

pub fn handle_connection(mut stream: TcpStream, shared: Arc<Mutex<AppState>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let client_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".into());

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut expected_len: Option<usize> = None;
    let mut max_bytes = MAX_HTTP_BYTES;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if expected_len.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        let req_line = head.lines().next().unwrap_or("");
                        if req_line.starts_with("POST /api/v1/updates/offline ")
                            || req_line.starts_with("POST /api/v1/backup/restore ")
                            || req_line.starts_with("POST /api/v1/configuration/restore ")
                        {
                            max_bytes = 64 * 1024 * 1024;
                        }
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        expected_len = Some(pos + 4 + cl);
                    }
                }
                if raw.len() > max_bytes {
                    let _ = json_resp(
                        &mut stream,
                        "413 Payload Too Large",
                        &obj(vec![("error", Value::String("request too large".into()))]),
                    );
                    return;
                }
                if let Some(want) = expected_len {
                    if raw.len() >= want {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }

    let Some(req) = parse_http(&raw) else {
        return;
    };

    // Serve compiled Vue 3 + Vite UI assets (100% local, zero CDN, strict CSP).
    if (req.method == "GET" || req.method == "HEAD") && (req.path == "/" || req.path == "/index.html") {
        let body = if req.method == "HEAD" { &[][..] } else { DASHBOARD_HTML.as_bytes() };
        let _ = write_response(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            body,
            &[("X-Aegis-Frontend", crate::FRONTEND_BUILD_VERSION)],
        );
        return;
    }
    if (req.method == "GET" || req.method == "HEAD") && req.path == "/assets/app.js" {
        let body = if req.method == "HEAD" { &[][..] } else { DASHBOARD_JS };
        let _ = write_response(&mut stream, "200 OK", "application/javascript; charset=utf-8", body, &[("X-Aegis-Frontend", crate::FRONTEND_BUILD_VERSION)]);
        return;
    }
    if (req.method == "GET" || req.method == "HEAD") && req.path == "/assets/style.css" {
        let body = if req.method == "HEAD" { &[][..] } else { DASHBOARD_CSS };
        let _ = write_response(&mut stream, "200 OK", "text/css; charset=utf-8", body, &[]);
        return;
    }
    if (req.method == "GET" || req.method == "HEAD") && req.path == "/favicon.svg" {
        let body = if req.method == "HEAD" { &[][..] } else { FAVICON_SVG };
        let _ = write_response(&mut stream, "200 OK", "image/svg+xml", body, &[]);
        return;
    }
    // Real SSE streaming AI Assistant endpoint (with PDF report internal tool trigger).
    if req.method == "POST" && req.path == "/api/v1/ai/chat/stream" {
        let (reply, source, inj, err_msg) = {
            let Ok(mut st) = shared.lock() else { return };
            let sess = match require_auth(&mut st, &req, true) {
                Ok(s) => s,
                Err(_) => {
                    let _ = json_resp(&mut stream, "401 Unauthorized", &obj(vec![("error", Value::String("authentication required".into()))]));
                    return;
                }
            };
            let Ok(b) = parse_body_json(&req) else {
                let _ = json_resp(&mut stream, "400 Bad Request", &obj(vec![("error", Value::String("invalid JSON".into()))]));
                return;
            };
            let prompt = b.get_str("prompt").unwrap_or("").to_string();
            let ad = crate::active_defense::ActiveDefenseState::load_from(std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH));
            let ctx = format!(
                "version={} fw_rules={} nat_rules={} dns_queries={} dns_blocked={} zones={} active_blocks={}",
                st.version, st.policy.rules.len(), st.policy.nat_rules.len(),
                st.dns_intel.total_queries, st.dns_intel.total_blocked, st.zones.len(), ad.blacklist.len()
            );
            let lower_p = prompt.to_ascii_lowercase();
            if lower_p.contains("relatório pdf") || lower_p.contains("relatorio pdf") || lower_p.contains("gerar pdf") || lower_p.contains("generate pdf") {
                let cs = crate::cluster::ClusterState::load_from(&crate::cluster::default_cluster_state_path());
                let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
                let pqc = crate::quantum::probe_capabilities();
                let tls_ok = st.data_dir.join("tls/server.crt").exists();
                let hl = crate::hyperlayer::status_json(!st.auth.needs_setup(), tls_ok, pqc.x25519_mlkem768 && pqc.ml_dsa_65 && pqc.ed25519, cs.quorum_ok, ti.blocked_ips.len() + ti.blocked_domains.len());
                let snap = crate::telemetry::collect_now();
                let summary = vec![
                    format!("Appliance: fw-01 | Versao: {} | Protocolo: AGP v{}", st.version, crate::agp::AGP_VERSION),
                    format!("HyperLayer score deterministico: {}/100 | Active Defense bloqueios: {}", hl.get_u64("deterministic_score").unwrap_or(0), ad.blacklist.len()),
                    format!("CPU: {} | Load 1m: {}", snap.cpu_usage_pct.map(|v| format!("{v:.1}%")).unwrap_or_else(|| "indisponivel".into()), snap.load_1m.map(|v| format!("{v:.2}")).unwrap_or_else(|| "indisponivel".into())),
                ];
                let bars: Vec<(String, f64)> = hl.get("layers").and_then(|v| v.as_array()).map(|arr| {
                    arr.iter().map(|l| (format!("{} {}", l.get_str("id").unwrap_or(""), l.get_str("name").unwrap_or("")), l.get_u64("coverage_score").unwrap_or(0) as f64)).collect()
                }).unwrap_or_default();
                match crate::reports::generate_and_store("executive", "7d", &summary, &bars) {
                    Ok(meta) => {
                        let id = meta.get_str("id").unwrap_or("").to_string();
                        let dl = meta.get_str("download_url").unwrap_or("").to_string();
                        let msg = format!("Relatório executivo PDF gerado com sucesso! ID: {id}. Download autenticado: {dl}");
                        st.audit.record("ai", &sess.username, sess.role.as_str(), "ai_report_pdf", &id, "ok", "PDF via AI chat");
                        (msg, "internal_tool_reports".to_string(), false, String::new())
                    }
                    Err(e) => (format!("Falha ao gerar PDF: {e}"), "internal_tool_reports".to_string(), false, e),
                }
            } else {
                let key = st.ai_api_key();
                let t0 = Instant::now();
                let prov = st.ai_config.provider.as_str().to_string();
                let model = st.ai_config.model.clone();
                match ai::chat(&st.ai_config, key.as_deref(), &prompt, &ctx) {
                    Ok(res) => {
                        let ms = t0.elapsed().as_millis() as u64;
                        let r = res.get_str("reply").unwrap_or("").to_string();
                        let s_name = res.get_str("source").unwrap_or(&prov).to_string();
                        let ij = res.get_bool("injection_detected").unwrap_or(false);
                        st.ai_config.record_call(&prov, &model, ms, !ij, "stream_chat", ((prompt.len() + r.len()) / 4) as u64);
                        (r, s_name, ij, String::new())
                    }
                    Err(e) => {
                        let ms = t0.elapsed().as_millis() as u64;
                        st.ai_config.record_call(&prov, &model, ms, false, &e, 0);
                        let (r, _) = ai::local_advisory_reply(&prompt, &ctx, st.ai_config.mode);
                        (r, "local_fallback".to_string(), false, e)
                    }
                }
            }
        };
        let mut sse = String::new();
        let meta = obj(vec![
            ("source", Value::String(source)),
            ("injection_detected", Value::Bool(inj)),
            ("provider_error", if err_msg.is_empty() { Value::Null } else { Value::String(err_msg) }),
        ]);
        sse.push_str(&format!("event: meta\ndata: {}\n\n", meta.to_json_string()));
        let words: Vec<&str> = reply.split(' ').collect();
        for chunk in words.chunks(3) {
            let txt = format!("{} ", chunk.join(" "));
            let d = obj(vec![("delta", Value::String(txt))]);
            sse.push_str(&format!("event: delta\ndata: {}\n\n", d.to_json_string()));
        }
        sse.push_str("event: done\ndata: {\"ok\":true}\n\n");
        let _ = write_response(&mut stream, "200 OK", "text/event-stream; charset=utf-8", sse.as_bytes(), &[("X-Accel-Buffering", "no")]);
        return;
    }
    // Raw YAML template download for Zabbix 7.0/7.4.
    if req.method == "GET" && req.path == "/api/v1/integrations/zabbix/template.yaml" {
        let auth_ok = {
            let Ok(mut st) = shared.lock() else { return };
            require_auth(&mut st, &req, false).is_ok()
        };
        if !auth_ok {
            let _ = json_resp(&mut stream, "401 Unauthorized", &obj(vec![("error", Value::String("authentication required".into()))]));
            return;
        }
        let yaml = std::fs::read_to_string("/usr/share/aegis/integrations/zabbix/template_aegis_by_http.yaml")
            .or_else(|_| std::fs::read_to_string("/opt/projects/aegis/integrations/zabbix/template_aegis_by_http.yaml"))
            .unwrap_or_else(|_| "# Zabbix template não encontrado no filesystem local.\n".into());
        let _ = write_response(&mut stream, "200 OK", "application/yaml; charset=utf-8", yaml.as_bytes(), &[("Content-Disposition", "attachment; filename=\"template_aegis_by_http.yaml\"")]);
        return;
    }
    // Raw Grafana dashboard JSON download.
    if req.method == "GET" && req.path.starts_with("/api/v1/integrations/grafana/dashboards/") && req.path.ends_with(".json") {
        let auth_ok = {
            let Ok(mut st) = shared.lock() else { return };
            require_auth(&mut st, &req, false).is_ok()
        };
        if !auth_ok {
            let _ = json_resp(&mut stream, "401 Unauthorized", &obj(vec![("error", Value::String("authentication required".into()))]));
            return;
        }
        let fname = req.path.trim_start_matches("/api/v1/integrations/grafana/dashboards/");
        if fname.contains("..") || fname.contains('/') || !fname.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            let _ = json_resp(&mut stream, "400 Bad Request", &obj(vec![("error", Value::String("invalid dashboard name".into()))]));
            return;
        }
        let p1 = format!("/usr/share/aegis/integrations/grafana/dashboards/{fname}");
        let p2 = format!("/opt/projects/aegis/integrations/grafana/dashboards/{fname}");
        match std::fs::read_to_string(&p1).or_else(|_| std::fs::read_to_string(&p2)) {
            Ok(data) => {
                let cd = format!("attachment; filename=\"{fname}\"");
                let _ = write_response(&mut stream, "200 OK", "application/json; charset=utf-8", data.as_bytes(), &[("Content-Disposition", &cd)]);
            }
            Err(_) => {
                let _ = json_resp(&mut stream, "404 Not Found", &obj(vec![("error", Value::String("dashboard not found".into()))]));
            }
        }
        return;
    }
    // Prometheus scrape config download.
    if req.method == "GET" && req.path == "/api/v1/integrations/prometheus/scrape.yml" {
        let auth_ok = {
            let Ok(mut st) = shared.lock() else { return };
            require_auth(&mut st, &req, false).is_ok()
        };
        if !auth_ok {
            let _ = json_resp(&mut stream, "401 Unauthorized", &obj(vec![("error", Value::String("authentication required".into()))]));
            return;
        }
        let yml = std::fs::read_to_string("/usr/share/aegis/integrations/prometheus/prometheus.yml")
            .or_else(|_| std::fs::read_to_string("/opt/projects/aegis/integrations/prometheus/prometheus.yml"))
            .unwrap_or_else(|_| "scrape_configs:\n  - job_name: 'aegis-firewall'\n    scheme: https\n    metrics_path: /metrics\n    static_configs:\n      - targets: ['10.120.1.104:443']\n".into());
        let _ = write_response(&mut stream, "200 OK", "application/yaml; charset=utf-8", yml.as_bytes(), &[("Content-Disposition", "attachment; filename=\"aegis-prometheus.yml\"")]);
        return;
    }

    // SSE stream for DNS Intelligence live telemetry.
    if req.method == "GET" && req.path == "/api/v1/dns/stream" {
        let payload = {
            let Ok(mut st) = shared.lock() else { return };
            if require_auth(&mut st, &req, false).is_err() {
                let _ = json_resp(
                    &mut stream,
                    "401 Unauthorized",
                    &obj(vec![("error", Value::String("authentication required".into()))]),
                );
                return;
            }
            st.dns_intel.stats_json().to_json_string()
        };
        let sse = format!("event: dns_snapshot\ndata: {payload}\n\n");
        let _ = write_response(
            &mut stream,
            "200 OK",
            "text/event-stream; charset=utf-8",
            sse.as_bytes(),
            &[("X-Accel-Buffering", "no")],
        );
        return;
    }

    // Authenticated OpenMetrics / Prometheus endpoint (`/metrics` alias).
    if req.method == "GET" && req.path == "/metrics" {
        let out = {
            let Ok(mut st) = shared.lock() else { return };
            if require_auth(&mut st, &req, false).is_err() {
                let _ = json_resp(&mut stream, "401 Unauthorized", &obj(vec![("error", Value::String("authentication required".into()))]));
                return;
            }
            let cs = crate::cluster::ClusterState::load_from(&crate::cluster::default_cluster_state_path());
            let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
            crate::telemetry::render_openmetrics(st.version, cs.quorum_ok, ti.blocked_ips.len() + ti.blocked_domains.len())
        };
        let _ = write_response(&mut stream, "200 OK", "text/plain; version=0.0.4; charset=utf-8", out.as_bytes(), &[]);
        return;
    }

    // Authenticated real binary PDF report download (stored outside webroot!).
    if req.method == "GET" && req.path.starts_with("/api/v1/reports/") && req.path.ends_with("/download") {
        let id = req.path.trim_start_matches("/api/v1/reports/").trim_end_matches("/download");
        {
            let Ok(mut st) = shared.lock() else { return };
            if require_auth(&mut st, &req, false).is_err() {
                let _ = json_resp(&mut stream, "401 Unauthorized", &obj(vec![("error", Value::String("authentication required".into()))]));
                return;
            }
        }
        match crate::reports::read_report_artifact(id) {
            Ok((bytes, ctype, ext)) => {
                let cd = format!("attachment; filename=\"{id}.{ext}\"");
                let _ = write_response(&mut stream, "200 OK", ctype, &bytes, &[("Content-Disposition", &cd)]);
            }
            Err(e) => {
                let _ = json_resp(&mut stream, "404 Not Found", &obj(vec![("error", Value::String(e))]));
            }
        }
        return;
    }

    let cid = csprng_hex(8).unwrap_or_else(|_| "00000000".into());
    let is_https = req
        .headers
        .get("x-forwarded-proto")
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
        || std::env::var("AEGIS_HTTPS_COOKIE").as_deref() == Ok("1");
    // Laboratory Monitor CSV export & Prometheus metrics (authenticated!)
    if req.method == "GET" && (req.path == "/api/v1/lab/monitor/csv" || req.path == "/api/v1/lab/metrics") {
        let authed = {
            let Ok(mut st_guard) = shared.lock() else { return; };
            require_auth(&mut st_guard, &req, false).is_ok()
        };
        if !authed {
            let _ = write_response(&mut stream, "401 Unauthorized", "application/json", b"{\"error\":\"unauthorized\"}", &[]);
            return;
        }
        if req.path.ends_with("/csv") {
            let csv = crate::lab_monitor::export_csv();
            let _ = write_response(&mut stream, "200 OK", "text/csv; charset=utf-8", csv.as_bytes(), &[("Content-Disposition", "attachment; filename=\"aegis-lab-monitor.csv\"")]);
        } else {
            let prom = crate::lab_monitor::prometheus_metrics();
            let _ = write_response(&mut stream, "200 OK", "text/plain; version=0.0.4; charset=utf-8", prom.as_bytes(), &[]);
        }
        return;
    }

    // Scoped Bearer-token telemetry ingest from AEGIS-LAB-CLIENT (no admin session, no shell exec!)
    if req.method == "POST" && req.path == "/api/v1/lab/ingest" {
        let bearer = req.headers.get("authorization")
            .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
            .unwrap_or("");
        if !crate::lab_monitor::verify_ingest_token(bearer) {
            let _ = write_response(&mut stream, "401 Unauthorized", "application/json", b"{\"error\":\"invalid or missing lab ingest token\"}", &[]);
            return;
        }
        let Ok(payload) = parse_body_json(&req) else {
            let _ = write_response(&mut stream, "400 Bad Request", "application/json", b"{\"error\":\"invalid JSON\"}", &[]);
            return;
        };
        match crate::lab_monitor::ingest_result(&payload) {
            Ok(r) => { let _ = write_response(&mut stream, "200 OK", "application/json", r.to_json_string().as_bytes(), &[]); }
            Err(e) => { let _ = write_response(&mut stream, "400 Bad Request", "application/json", obj(vec![("error", Value::String(e))]).to_json_string().as_bytes(), &[]); }
        }
        return;
    }

    // Bounded PCAP binary download (path traversal strictly rejected!)
    if req.method == "GET" && req.path.starts_with("/api/v1/diagnostics/captures/") && req.path.ends_with("/download") {
        let authed = {
            let Ok(mut st_guard) = shared.lock() else { return; };
            require_auth(&mut st_guard, &req, false).is_ok()
        };
        if !authed {
            let _ = write_response(&mut stream, "401 Unauthorized", "application/json", b"{\"error\":\"unauthorized\"}", &[]);
            return;
        }
        let inner = req.path.trim_start_matches("/api/v1/diagnostics/captures/").trim_end_matches("/download");
        let Ok(safe_name) = crate::diagnostics::validate_pcap_name(inner) else {
            let _ = write_response(&mut stream, "400 Bad Request", "application/json", b"{\"error\":\"invalid filename\"}", &[]);
            return;
        };
        let fp = std::path::Path::new(crate::diagnostics::CAPTURES_DIR).join(&safe_name);
        if let Some(fp_bytes) = std::fs::read(&fp).ok() {
            let disp = format!("attachment; filename=\"{safe_name}\"");
            let _ = write_response(&mut stream, "200 OK", "application/vnd.tcpdump-pcap", &fp_bytes, &[("Content-Disposition", disp.as_str())]);
        } else {
            let _ = write_response(&mut stream, "404 Not Found", "application/json", b"{\"error\":\"capture not found\"}", &[]);
        }
        return;
    }

    // Authenticated download of AEGIS Connect client packages / installers
    if req.method == "GET" && req.path.starts_with("/api/v1/downloads/") {
        let mut st_guard = match shared.lock() { Ok(g) => g, Err(_) => return };
        if let Err((st_code, val)) = require_auth(&mut st_guard, &req, false) {
            let _ = write_response(&mut stream, st_code, "application/json", val.to_json_string().as_bytes(), &[]);
            return;
        }
        let name = req.path.trim_start_matches("/api/v1/downloads/");
        if name.is_empty() || name.contains("..") || name.contains('/') || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
            let _ = write_response(&mut stream, "400 Bad Request", "application/json", b"{\"error\":\"invalid artifact name\"}", &[]);
            return;
        }
        if let Some(p) = resolve_download_artifact(name) {
            if let Ok(bytes) = std::fs::read(&p) {
                let ctype = if name.ends_with(".deb") { "application/vnd.debian.binary-package" }
                    else if name.ends_with(".sh") { "text/x-shellscript; charset=utf-8" }
                    else { "application/octet-stream" };
                let disp = format!("attachment; filename=\"{name}\"");
                let _ = write_response(&mut stream, "200 OK", ctype, &bytes, &[("Content-Disposition", disp.as_str())]);
                return;
            }
        }
        let _ = write_response(&mut stream, "404 Not Found", "application/json", b"{\"error\":\"artifact not found\"}", &[]);
        return;
    }

    // Encrypted .aegbackup binary export (POST with { password } + CSRF)
    if req.method == "POST" && (req.path == "/api/v1/configuration/backup/encrypted" || (req.path == "/api/v1/backup/export" && parse_body_json(&req).ok().and_then(|b| b.get_str("password").map(|s| !s.is_empty())).unwrap_or(false))) {
        let mut st_guard = match shared.lock() { Ok(g) => g, Err(_) => return };
        let sess = match require_auth(&mut st_guard, &req, true) {
            Ok(s) => s,
            Err((st_code, val)) => {
                let _ = write_response(&mut stream, st_code, "application/json", val.to_json_string().as_bytes(), &[]);
                return;
            }
        };
        if !sess.role.can_manage_users() {
            let _ = write_response(&mut stream, "403 Forbidden", "application/json", b"{\"error\":\"Administrator role required\"}", &[]);
            return;
        }
        let Ok(b) = parse_body_json(&req) else {
            let _ = write_response(&mut stream, "400 Bad Request", "application/json", b"{\"error\":\"invalid JSON\"}", &[]);
            return;
        };
        let pw = b.get_str("password").unwrap_or("");
        match st_guard.store.export_backup() {
            Ok(mut bundle) => {
                if let Value::Object(ref mut m) = bundle {
                    m.insert("firewall_policy".into(), st_guard.policy.to_json());
                    m.insert("services".into(), obj(vec![
                        ("dhcpv4", crate::services::load_dhcpv4()),
                        ("unbound", crate::services::load_unbound()),
                        ("ntp", crate::services::load_ntp()),
                        ("dhcpv6_ra", crate::services::load_dhcpv6_ra()),
                    ]));
                    m.insert("dns_shield".into(), crate::dns_shield::load_config());
                    m.insert("content_shield".into(), crate::content_shield::load_config());
                    m.insert("tunnel_guardian".into(), crate::tunnel_guardian::load_config());
                    m.insert("browser_shield".into(), crate::browser_shield::load_state());
                    m.insert("session_policy".into(), st_guard.auth.get_session_policy().to_json());
                    m.insert("lb".into(), crate::lb::load_config());
                }
                match crate::backup::encrypt_backup(bundle.to_json_string().as_bytes(), pw, st_guard.version) {
                    Ok(bin) => {
                        st_guard.audit.record("bk-enc", &sess.username, sess.role.as_str(), "backup_export_encrypted", "config", "ok", ".aegbackup");
                        let _ = write_response(
                            &mut stream,
                            "200 OK",
                            "application/octet-stream",
                            &bin,
                            &[("Content-Disposition", "attachment; filename=\"aegis-backup.aegbackup\"")],
                        );
                    }
                    Err(e) => {
                        let _ = write_response(&mut stream, "400 Bad Request", "application/json", obj(vec![("error", Value::String(e))]).to_json_string().as_bytes(), &[]);
                    }
                }
            }
            Err(e) => {
                let _ = write_response(&mut stream, "500 Internal Server Error", "application/json", obj(vec![("error", Value::String(e))]).to_json_string().as_bytes(), &[]);
            }
        }
        return;
    }

    let (status, body) = {
        let Ok(mut st) = shared.lock() else {
            return;
        };
        route_api(&mut st, &req, &client_ip, &cid)
    };
    let mut final_extra = Vec::new();
    let cid_owned = cid.clone();
    final_extra.push(("X-Correlation-ID", cid_owned.as_str()));
    let cookie_owned;
    if (req.path == "/api/v1/auth/login" || req.path == "/api/v1/auth/mfa/login") && status == "200 OK" {
        if let Some(tok) = body.get_str("token") {
            let secure = if is_https { "; Secure" } else { "" };
            cookie_owned = format!("aegis_session={tok}; HttpOnly; SameSite=Strict; Path=/{secure}");
            final_extra.push(("Set-Cookie", cookie_owned.as_str()));
        }
    } else if req.path == "/api/v1/auth/logout" {
        let secure = if is_https { "; Secure" } else { "" };
        cookie_owned = format!("aegis_session=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/{secure}");
        final_extra.push(("Set-Cookie", cookie_owned.as_str()));
    }
    if is_https {
        final_extra.push(("Strict-Transport-Security", "max-age=31536000; includeSubDomains"));
    }
    let _ = write_response(
        &mut stream,
        status,
        "application/json; charset=utf-8",
        body.to_json_string().as_bytes(),
        &final_extra,
    );
}


fn ensure_ping_installed(cid: &str) {
    if std::path::Path::new("/usr/bin/ping").exists() || std::path::Path::new("/bin/ping").exists() {
        return;
    }
    let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
    if pkg_sock.exists() {
        let _ = crate::ipc::call_agent_timeout(&pkg_sock, &obj(vec![
            ("op", Value::String("apt_ctl".into())),
            ("action", Value::String("install".into())),
            ("package", Value::String("iputils-ping".into())),
            ("correlation_id", Value::String(cid.into())),
        ]), 90);
    }
}

fn classify_pkg_err(e: &str) -> (&'static str, Value) {
    let low = e.to_ascii_lowercase();
    let (status, code) = if low.contains("allowlist") || low.contains("unauthorized") {
        ("403 Forbidden", "ERR_PKG_UNAUTHORIZED")
    } else if low.contains("missing required") || low.contains("invalid json") || low.contains("invalid debian") || low.contains("invalid offline") {
        ("400 Bad Request", "ERR_INVALID_REQUEST")
    } else if low.contains("unsupported") {
        ("400 Bad Request", "ERR_UNSUPPORTED_OP")
    } else if low.contains("already running") || low.contains("already in progress") {
        ("409 Conflict", "ERR_CONCURRENT_UPDATE")
    } else if low.contains("insufficient") || low.contains("disk space") {
        ("507 Insufficient Storage", "ERR_INSUFFICIENT_STORAGE")
    } else if low.contains("signature") {
        ("422 Unprocessable Entity", "ERR_SIGNATURE_FAILED")
    } else if low.contains("agp request failed") || low.contains("could not connect") || low.contains("timed out") {
        ("502 Bad Gateway", "ERR_REPO_UNAVAILABLE")
    } else {
        ("500 Internal Server Error", "ERR_UPDATE_FAILED")
    };
    (status, obj(vec![("error_code", Value::String(code.into())), ("error", Value::String(e.into()))]))
}

fn route_api(
    st: &mut AppState,
    req: &HttpRequest,
    client_ip: &str,
    cid: &str,
) -> (&'static str, Value) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/openapi.json") => ("200 OK", openapi_spec()),

        ("GET", "/api/v1/auth/status") => {
            let tok_opt = extract_bearer_or_cookie(req);
            let had_token = tok_opt.is_some();
            let sess = tok_opt.and_then(|t| st.auth.validate_session_ex(&t, false));
            let policy = st.auth.get_session_policy();
            let now = crate::auth::now_epoch();
            let user_obj = sess
                .as_ref()
                .map(|s| {
                    obj(vec![
                        ("username", Value::String(s.username.clone())),
                        ("role", Value::String(s.role.as_str().into())),
                        ("csrf_token", Value::String(s.csrf.clone())),
                        ("session_id", Value::String(s.session_id.clone())),
                    ])
                })
                .unwrap_or(Value::Null);
            let mut fields = vec![
                ("needs_setup", Value::Bool(st.auth.needs_setup())),
                ("authenticated", Value::Bool(sess.is_some())),
                ("version", Value::String(crate::updater::Updater::default_system().installed_version())),
                ("running_version", Value::String(st.version.into())),
                ("server_time", Value::Number(now as f64)),
                ("warning_secs", Value::Number(policy.warning_secs as f64)),
                ("user", user_obj),
            ];
            if let Some(ref s) = sess {
                fields.push(("username", Value::String(s.username.clone())));
                fields.push(("role", Value::String(s.role.as_str().into())));
                fields.push(("csrf_token", Value::String(s.csrf.clone())));
                fields.push(("session_id", Value::String(s.session_id.clone())));
                fields.push(("expires_at", Value::Number(s.expires_at as f64)));
                fields.push(("idle_expires_at", Value::Number(s.idle_expires_at as f64)));
                fields.push(("last_activity_at", Value::Number(s.last_activity_at as f64)));
            } else if had_token {
                fields.push(("code", Value::String("session_expired".into())));
            }
            ("200 OK", obj(fields))
        }

        ("POST", "/api/v1/auth/setup") => {
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let u = b.get_str("username").unwrap_or("");
            let p = b.get_str("password").unwrap_or("");
            match st.auth.setup_initial_admin(u, p) {
                Ok(()) => {
                    st.audit.record(cid, u, "Administrator", "setup_admin", "auth", "ok", "initial administrator created");
                    ("201 Created", obj(vec![("ok", Value::Bool(true))]))
                }
                Err(e) => {
                    st.audit.record(cid, u, "anonymous", "setup_admin", "auth", "denied", &e);
                    ("400 Bad Request", obj(vec![("error", Value::String(e))]))
                }
            }
        }

        ("POST", "/api/v1/auth/login") => {
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let u = b.get_str("username").unwrap_or("");
            let p = b.get_str("password").unwrap_or("");
            match st.auth.login(u, p, client_ip) {
                Ok(sess) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "login", "auth", "ok", "session issued");
                    ("200 OK", session_payload(st, sess))
                }
                Err(e) => {
                    if let Some(ch) = e.strip_prefix("mfa_required:") {
                        st.audit.record(cid, u, "anonymous", "login_mfa_challenge", "auth", "ok", "mfa challenge issued");
                        return (
                            "200 OK",
                            obj(vec![
                                ("mfa_required", Value::Bool(true)),
                                ("challenge_token", Value::String(ch.into())),
                                ("username", Value::String(u.into())),
                            ]),
                        );
                    }
                    let http_code = if e == "rate_limited" {
                        "429 Too Many Requests"
                    } else if e == "account_disabled" {
                        "403 Forbidden"
                    } else {
                        "401 Unauthorized"
                    };
                    st.audit.record(cid, u, "anonymous", "login", "auth", "failed", &e);
                    (http_code, obj(vec![("error", Value::String(e.clone())), ("code", Value::String(e))]))
                }
            }
        }

        ("POST", "/api/v1/auth/mfa/login") => {
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let ch = b.get_str("challenge_token").unwrap_or("");
            let code = b.get_str("code").unwrap_or("");
            match st.auth.complete_mfa_login(ch, code, client_ip) {
                Ok(sess) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "login_mfa", "auth", "ok", "mfa session issued");
                    ("200 OK", session_payload(st, sess))
                }
                Err(e) => {
                    let http_code = if e == "rate_limited" {
                        "429 Too Many Requests"
                    } else if e == "account_disabled" {
                        "403 Forbidden"
                    } else {
                        "401 Unauthorized"
                    };
                    st.audit.record(cid, "mfa", "anonymous", "login_mfa", "auth", "failed", &e);
                    (http_code, obj(vec![("error", Value::String(e.clone())), ("code", Value::String(e))]))
                }
            }
        }

        ("POST", "/api/v1/auth/logout") => {
            if let Some(tok) = extract_bearer_or_cookie(req) {
                let _ = st.auth.revoke_session(&tok);
            }
            st.audit.record(cid, "session", "-", "logout", "auth", "ok", "session revoked");
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }

        ("POST", "/api/v1/auth/renew") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            match st.auth.renew_session(&sess.token) {
                Ok(r) => {
                    let pol = st.auth.get_session_policy();
                    let now = crate::auth::now_epoch();
                    st.audit.record(cid, &r.username, r.role.as_str(), "session_renew", "auth", "ok", "session extended");
                    ("200 OK", obj(vec![
                        ("ok", Value::Bool(true)),
                        ("session_id", Value::String(r.session_id)),
                        ("expires_at", Value::Number(r.expires_at as f64)),
                        ("idle_expires_at", Value::Number(r.idle_expires_at as f64)),
                        ("warning_secs", Value::Number(pol.warning_secs as f64)),
                        ("server_time", Value::Number(now as f64)),
                    ]))
                }
                Err(e) => ("401 Unauthorized", obj(vec![("error", Value::String(e.clone())), ("code", Value::String(e))])),
            }
        }

        ("GET", "/api/v1/system/sessions") => {
            let sess = match require_auth(st, req, false) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into())), ("code", Value::String("forbidden".into()))]));
            }
            let list = st.auth.list_active_sessions(Some(&sess.token));
            ("200 OK", obj(vec![
                ("sessions", Value::Array(list)),
                ("policy", st.auth.get_session_policy().to_json()),
                ("server_time", Value::Number(crate::auth::now_epoch() as f64)),
            ]))
        }

        ("POST", "/api/v1/system/sessions/revoke") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into())), ("code", Value::String("forbidden".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into())), ("code", Value::String("invalid_json".into()))]));
            };
            if b.get_bool("revoke_all_others").unwrap_or(false) {
                let n = st.auth.revoke_other_sessions(&sess.token);
                st.audit.record(cid, &sess.username, sess.role.as_str(), "sessions_revoke_others", "auth", "ok", &format!("revoked={n}"));
                return ("200 OK", obj(vec![("ok", Value::Bool(true)), ("revoked_count", Value::Number(n as f64))]));
            }
            let sid = b.get_str("session_id").unwrap_or("").trim();
            if sid.is_empty() {
                return ("400 Bad Request", obj(vec![("error", Value::String("session_id required".into())), ("code", Value::String("validation_error".into()))]));
            }
            let ok = st.auth.revoke_session_by_id(sid);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "session_revoke", sid, if ok { "ok" } else { "not_found" }, "manual session revocation");
            if ok {
                ("200 OK", obj(vec![("ok", Value::Bool(true)), ("revoked_id", Value::String(sid.into()))]))
            } else {
                ("404 Not Found", obj(vec![("error", Value::String("session not found".into())), ("code", Value::String("not_found".into()))]))
            }
        }

        ("GET", "/api/v1/system/sessions/policy") => {
            let sess = match require_auth(st, req, false) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into())), ("code", Value::String("forbidden".into()))]));
            }
            ("200 OK", st.auth.get_session_policy().to_json())
        }

        ("POST", "/api/v1/system/sessions/policy") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into())), ("code", Value::String("forbidden".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into())), ("code", Value::String("invalid_json".into()))]));
            };
            let pol = match crate::auth::SessionPolicy::from_json(&b) {
                Ok(p) => p,
                Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e)), ("code", Value::String("validation_error".into()))])),
            };
            match st.auth.set_session_policy(pol) {
                Ok(saved) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "session_policy_save", "auth", "ok", &format!("idle={} abs={}", saved.idle_timeout_secs, saved.absolute_lifetime_secs));
                    ("200 OK", saved.to_json())
                }
                Err(e) => classify_pkg_err(&e),
            }
        }

        ("GET", "/api/v1/system/status") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            ("200 OK", st.telemetry_json())
        }

        ("GET", "/api/v1/system/diagnostics") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            let pending = st.fw_engine.pending_status();
            (
                "200 OK",
                obj(vec![
                    ("telemetry", st.telemetry_json()),
                    ("pending_firewall_commit", pending.unwrap_or(Value::Null)),
                    ("snapshots", Value::Array(st.store.list_snapshots().into_iter().map(Value::String).collect())),
                ]),
            )
        }

        ("GET", "/api/v1/system/updates") | ("GET", "/api/v1/updates/status") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            let u = crate::updater::Updater::default_system();
            let mut m = u.status_json().as_object().cloned().unwrap_or_default();
            m.insert("history".into(), Value::Array(u.history(30)));
            m.insert("available_disk_bytes".into(), Value::Number(u.available_disk_bytes() as f64));
            m.insert("has_previous_backup".into(), Value::Bool(u.state_dir.join("backups").join("previous").join("version").exists()));
            m.insert("channels".into(), Value::Array(crate::agp::CHANNELS.iter().map(|c| Value::String((*c).into())).collect()));
            ("200 OK", Value::Object(m))
        }

        ("GET", "/api/v1/updates/logs") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            let u = crate::updater::Updater::default_system();
            u.reconcile_stale_progress();
            let tx_id = Some(req.query.as_str()).and_then(|q| {
                q.split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == "tx_id").map(|(_, v)| v.to_string()))
            });
            let prog = Value::Object(u.read_json_obj(&u.progress_path()));
            let logs = u.read_tx_logs(tx_id.as_deref(), 400);
            ("200 OK", obj(vec![
                ("tx_id", Value::String(tx_id.or_else(|| prog.get_str("tx_id").map(str::to_string)).unwrap_or_default())),
                ("progress", prog),
                ("logs", Value::Array(logs)),
            ]))
        }

        ("POST", "/api/v1/updates/cancel") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let u = crate::updater::Updater::default_system();
            match u.request_cancel() {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "update_cancel", "agp", "ok", "pre-install cancel requested");
                    ("200 OK", obj(vec![("ok", Value::Bool(true)), ("cancelled", Value::Bool(true))]))
                }
                Err(e) => ("409 Conflict", obj(vec![("error", Value::String(e))])),
            }
        }

        ("POST", "/api/v1/updates/channel") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let ch = b.get_str("channel").unwrap_or("");
            if !crate::agp::is_valid_channel(ch) {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid update channel".into()))]));
            }
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            let u = crate::updater::Updater::default_system();
            if pkg_sock.exists() {
                match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                    ("op", Value::String("update_ctl".into())),
                    ("action", Value::String("set-channel".into())),
                    ("channel", Value::String(ch.into())),
                    ("correlation_id", Value::String(cid.into())),
                ])) {
                    Ok(_) => {
                        let cfg = crate::updater::UpdateConfig::load(&u.config_path);
                        st.audit.record(cid, &sess.username, sess.role.as_str(), "update_channel", ch, "ok", "channel changed via ipc");
                        ("200 OK", cfg.to_json())
                    }
                    Err(e) => classify_pkg_err(&e),
                }
            } else {
                let mut cfg = crate::updater::UpdateConfig::load(&u.config_path);
                cfg.channel = ch.into();
                if let Err(e) = cfg.save(&u.config_path) {
                    return ("500 Internal Server Error", obj(vec![("error", Value::String(e))]));
                }
                st.audit.record(cid, &sess.username, sess.role.as_str(), "update_channel", ch, "ok", "channel changed");
                ("200 OK", cfg.to_json())
            }
        }

        ("POST", "/api/v1/updates/settings") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let u = crate::updater::Updater::default_system();
            let mut cfg = crate::updater::UpdateConfig::load(&u.config_path);
            if let Some(p) = b.get_str("provider") {
                if matches!(p, "github" | "onprem" | "custom") {
                    cfg.provider = p.into();
                }
            }
            if let Some(gr) = b.get_str("github_repo") {
                let g = gr.trim();
                if !g.is_empty() && g.contains('/') && !g.contains("..") {
                    cfg.github_repo = g.into();
                }
            }
            if let Some(url) = b.get_str("server_url") {
                let t = url.trim();
                let ssrf_bad = t.contains("169.254.169.254") || t.contains("metadata.google") || (!t.starts_with("https://") && !t.starts_with("http://127.0.0.1") && !t.starts_with("http://localhost"));
                if t.is_empty() || ssrf_bad {
                    return ("400 Bad Request", obj(vec![("error", Value::String("invalid or disallowed repository URL (HTTPS required)".into()))]));
                }
                cfg.server_url = t.into();
            } else if cfg.provider == "github" {
                cfg.server_url = format!("https://raw.githubusercontent.com/{}/main", cfg.github_repo.trim_matches('/'));
            }
            if let Some(ch) = b.get_str("channel") {
                if crate::agp::is_valid_channel(ch) { cfg.channel = ch.into(); }
            }
            if let Some(v) = b.get_bool("automatic_check") { cfg.automatic_check = v; }
            if let Some(v) = b.get_u64("check_interval_minutes") { cfg.check_interval_minutes = v.clamp(15, 10080); }
            if let Some(v) = b.get_bool("automatic_download") { cfg.automatic_download = v; }
            if let Some(v) = b.get_bool("automatic_install") { cfg.automatic_install = v; }
            if let Some(v) = b.get_bool("security_auto_install") { cfg.security_auto_install = v; }
            if let Some(v) = b.get_bool("allow_downgrade") { cfg.allow_downgrade = v; }
            if let Some(v) = b.get_bool("rollback_enabled") { cfg.rollback_enabled = v; }
            if let Some(v) = b.get_bool("verify_tls") { cfg.verify_tls = v; }
            if let Err(e) = cfg.save(&u.config_path) {
                return ("500 Internal Server Error", obj(vec![("error", Value::String(e))]));
            }
            st.audit.record(cid, &sess.username, sess.role.as_str(), "update_settings", &cfg.server_url, "ok", &cfg.channel);
            ("200 OK", cfg.to_json())
        }

        ("POST", "/api/v1/updates/check") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let out = Command::new("aegis-updater").arg("check").output();
            match out {
                Ok(o) if o.status.success() => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "update_check", "agp", "ok", "checked updates");
                    let body = json::parse(String::from_utf8_lossy(&o.stdout).trim())
                        .unwrap_or_else(|_| obj(vec![("raw", Value::String(String::from_utf8_lossy(&o.stdout).into()))]));
                    ("200 OK", body)
                }
                Ok(o) => ("502 Bad Gateway", obj(vec![("error", Value::String(String::from_utf8_lossy(&o.stderr).trim().into()))])),
                Err(e) => ("500 Internal Server Error", obj(vec![("error", Value::String(format!("aegis-updater unavailable: {e}")))])),
            }
        }

        ("POST", "/api/v1/updates/download") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() { return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))])); }
            let u = crate::updater::Updater::default_system();
            if u.state_dir.join("updater.lock").exists() {
                return ("409 Conflict", obj(vec![("error_code", Value::String("ERR_CONCURRENT_UPDATE".into())), ("error", Value::String("Another update transaction is already in progress".into()))]));
            }
            match Command::new("aegis-updater").arg("download").spawn() {
                Ok(_child) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "update_download", "agp", "started", "async download started");
                    ("202 Accepted", obj(vec![("ok", Value::Bool(true)), ("started", Value::Bool(true))]))
                }
                Err(e) => ("500 Internal Server Error", obj(vec![("error", Value::String(format!("aegis-updater spawn failed: {e}")))])),
            }
        }

        ("POST", "/api/v1/updates/install") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() { return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))])); }
            if parse_body_json(req).ok().and_then(|b| b.get_bool("confirm")) != Some(true) {
                return ("400 Bad Request", obj(vec![("error", Value::String("Upgrade confirmation required".into()))]));
            }
            let u = crate::updater::Updater::default_system();
            if u.state_dir.join("updater.lock").exists() {
                return ("409 Conflict", obj(vec![("error_code", Value::String("ERR_CONCURRENT_UPDATE".into())), ("error", Value::String("Another update installation is already in progress".into()))]));
            }
            if u.available_disk_bytes() > 0 && u.available_disk_bytes() < crate::updater::MIN_FREE_DISK_BYTES {
                return ("507 Insufficient Storage", obj(vec![("error_code", Value::String("ERR_INSUFFICIENT_STORAGE".into())), ("error", Value::String("Insufficient storage available for platform upgrade".into()))]));
            }
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                ("op", Value::String("update_ctl".into())),
                ("action", Value::String("install".into())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "update_install", "agp", "started", "async worker triggered");
                    ("202 Accepted", r)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }

        ("POST", "/api/v1/updates/rollback") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() { return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))])); }
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            match crate::ipc::call_agent_timeout(&pkg_sock, &obj(vec![
                ("op", Value::String("update_ctl".into())),
                ("action", Value::String("rollback".into())),
                ("correlation_id", Value::String(cid.into())),
            ]), 60) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "update_rollback", "agp", "ok", "rolled back");
                    ("200 OK", r)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("POST", "/api/v1/updates/offline") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() { return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))])); }
            let is_json = req.body.first().copied() == Some(b'{')
                || req.headers.get("content-type").map(|ct| ct.to_ascii_lowercase().contains("application/json")).unwrap_or(false);
            let bytes = if !is_json {
                if req.body.is_empty() || req.body.len() > 64 * 1024 * 1024 {
                    return ("400 Bad Request", obj(vec![("error", Value::String("missing or oversized .agp payload".into()))]));
                }
                req.body.clone()
            } else {
                let body_str = String::from_utf8_lossy(&req.body);
                let hex = if let Some(pos) = body_str.find("\"bundle_hex\"") {
                    let rest = &body_str[pos + "\"bundle_hex\"".len()..];
                    if let Some(q1) = rest.find('"') {
                        let after_q1 = &rest[q1 + 1..];
                        after_q1.find('"').map(|q2| after_q1[..q2].trim()).unwrap_or("")
                    } else { "" }
                } else { "" };
                if hex.is_empty() || hex.len() % 2 != 0 {
                    return ("400 Bad Request", obj(vec![("error", Value::String("missing or invalid bundle_hex".into()))]));
                }
                let mut decoded = Vec::with_capacity(hex.len() / 2);
                for i in (0..hex.len()).step_by(2) {
                    let Ok(byte) = u8::from_str_radix(&hex[i..i + 2], 16) else {
                        return ("400 Bad Request", obj(vec![("error", Value::String("invalid hex byte".into()))]));
                    };
                    decoded.push(byte);
                }
                decoded
            };
            let u = crate::updater::Updater::default_system();
            let off_dir = u.state_dir.join("offline");
            let _ = fs::create_dir_all(&off_dir);
            let off_path = off_dir.join("upload.agp");
            if let Err(e) = fs::write(&off_path, &bytes) {
                return ("500 Internal Server Error", obj(vec![("error", Value::String(e.to_string()))]));
            }
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            match crate::ipc::call_agent_timeout(&pkg_sock, &obj(vec![
                ("op", Value::String("update_ctl".into())),
                ("action", Value::String("install-offline".into())),
                ("bundle_path", Value::String(off_path.display().to_string())),
                ("correlation_id", Value::String(cid.into())),
            ]), 60) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "update_offline", "upload.agp", "ok", "installed");
                    ("200 OK", r)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("GET", "/api/v1/updates/diagnostics") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let u = crate::updater::Updater::default_system();
            let cfg = crate::updater::UpdateConfig::load(&u.config_path);
            let base = cfg.server_url.trim_end_matches('/');
            let mut args = vec!["-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5"];
            if !cfg.verify_tls { args.push("-k"); }
            let health_url = format!("{base}/health");
            let mut a_h = args.clone(); a_h.push(&health_url);
            let h_code = Command::new("curl").args(&a_h).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_else(|| "000".into());
            let meta_url = format!("{base}/channels/{}/amd64.json", cfg.channel);
            let mut a_m = args.clone(); a_m.push(&meta_url);
            let m_code = Command::new("curl").args(&a_m).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_else(|| "000".into());
            let root_pub_ok = u.trust_dir.join("root.pub").exists();
            ("200 OK", obj(vec![
                ("server_url", Value::String(cfg.server_url)),
                ("channel", Value::String(cfg.channel)),
                ("verify_tls", Value::Bool(cfg.verify_tls)),
                ("health_http_code", Value::String(h_code.clone())),
                ("channel_http_code", Value::String(m_code)),
                ("root_pub_present", Value::Bool(root_pub_ok)),
                ("reachable", Value::Bool(h_code == "200")),
            ]))
        }

        ("GET", "/api/v1/updates/release-notes") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let u = crate::updater::Updater::default_system();
            let cfg = crate::updater::UpdateConfig::load(&u.config_path);
            let base = cfg.server_url.trim_end_matches('/');
            let meta = Value::Object(u.read_json_obj(&u.check_meta_path()));
            let staged_ver = meta.get_str("latest_verified_version")
                .map(str::to_string)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| u.installed_version());
            let rn_url = format!("{base}/releases/{staged_ver}/release-notes/notes.json");
            let mut args = vec!["-sS", "--max-time", "5"];
            if !cfg.verify_tls { args.push("-k"); }
            args.push(&rn_url);
            let fetched = Command::new("curl").args(&args).output().ok()
                .filter(|o| o.status.success())
                .and_then(|o| json::parse(&String::from_utf8_lossy(&o.stdout)).ok());
            match fetched {
                Some(v) => ("200 OK", v),
                None => ("200 OK", obj(vec![("version", Value::String(staged_ver)), ("available", Value::Bool(false))])),
            }
        }

        ("GET", "/api/v1/updates/impact") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let u = crate::updater::Updater::default_system();
            let cfg = crate::updater::UpdateConfig::load(&u.config_path);
            let base = cfg.server_url.trim_end_matches('/');
            let meta = Value::Object(u.read_json_obj(&u.check_meta_path()));
            let target_ver = meta.get_str("latest_verified_version")
                .map(str::to_string)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| u.installed_version());
            let rn_url = format!("{base}/releases/{target_ver}/release-notes/notes.json");
            let mut args = vec!["-sS", "--max-time", "5"];
            if !cfg.verify_tls { args.push("-k"); }
            args.push(&rn_url);
            let notes = Command::new("curl").args(&args).output().ok()
                .filter(|o| o.status.success())
                .and_then(|o| json::parse(&String::from_utf8_lossy(&o.stdout)).ok());
            ("200 OK", u.impact_analysis(notes.as_ref()))
        }

        ("POST", "/api/v1/updates/schedule") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let u = crate::updater::Updater::default_system();
            let scheduled_at = b.get_str("scheduled_at").unwrap_or("").trim().to_string();
            u.update_check_meta(|m| {
                if scheduled_at.is_empty() {
                    m.remove("scheduled_at");
                } else {
                    m.insert("scheduled_at".into(), Value::String(scheduled_at.clone()));
                }
            });
            st.audit.record(cid, &sess.username, sess.role.as_str(), "update_schedule", "agp", "ok", &scheduled_at);
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("scheduled_at", Value::String(scheduled_at))]))
        }

        ("GET", "/api/v1/cluster/status") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            let cpath = crate::cluster::default_cluster_state_path();
            let cs = crate::cluster::ClusterState::load_from(&cpath);
            ("200 OK", cs.status_json())
        }

        ("POST", "/api/v1/cluster/init") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let cluster_id = b.get_str("cluster_id").unwrap_or("aegis-ha");
            let node_id = b.get_str("node_id").unwrap_or("fw-01");
            let addr = b.get_str("address").unwrap_or("127.0.0.1:8095");
            let cpath = crate::cluster::default_cluster_state_path();
            let mut cs = crate::cluster::ClusterState::load_from(&cpath);
            match cs.init_cluster(cluster_id, node_id, addr, st.version, crate::cluster::ClusterMode::ActiveStandby)
                .and_then(|_| cs.save_to(&cpath))
            {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "cluster_init", cluster_id, "ok", "cluster initialized");
                    ("200 OK", cs.status_json())
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("POST", "/api/v1/cluster/invite") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let cpath = crate::cluster::default_cluster_state_path();
            let mut cs = crate::cluster::ClusterState::load_from(&cpath);
            match cs.create_invite(900).and_then(|tok| cs.save_to(&cpath).map(|_| tok)) {
                Ok(tok) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "cluster_invite", "cluster", "ok", "enrollment token issued");
                    ("200 OK", obj(vec![("ok", Value::Bool(true)), ("invite_token", Value::String(tok))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("POST", "/api/v1/cluster/approve") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let nid = b.get_str("node_id").unwrap_or("");
            let cpath = crate::cluster::default_cluster_state_path();
            let mut cs = crate::cluster::ClusterState::load_from(&cpath);
            match cs.approve_node(nid).and_then(|fp| cs.save_to(&cpath).map(|_| fp)) {
                Ok(fp) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "cluster_approve", nid, "ok", "node approved");
                    ("200 OK", obj(vec![("ok", Value::Bool(true)), ("cert_fingerprint", Value::String(fp))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("POST", "/api/v1/cluster/revoke") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let nid = b.get_str("node_id").unwrap_or("");
            let cpath = crate::cluster::default_cluster_state_path();
            let mut cs = crate::cluster::ClusterState::load_from(&cpath);
            match cs.revoke_node(nid).and_then(|_| cs.save_to(&cpath)) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "cluster_revoke", nid, "ok", "node revoked");
                    ("200 OK", obj(vec![("ok", Value::Bool(true))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("POST", "/api/v1/cluster/failover") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let target = b.get_str("target_node_id").unwrap_or("");
            let cpath = crate::cluster::default_cluster_state_path();
            let mut cs = crate::cluster::ClusterState::load_from(&cpath);
            match cs.planned_failover(target).and_then(|_| cs.save_to(&cpath)) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "cluster_failover", target, "ok", "planned failover executed");
                    ("200 OK", cs.status_json())
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("POST", "/api/v1/cluster/sync") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let cpath = crate::cluster::default_cluster_state_path();
            let mut cs = crate::cluster::ClusterState::load_from(&cpath);
            cs.update_sync_digest(&st.policy.to_json().to_json_string());
            let _ = cs.save_to(&cpath);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "cluster_sync", "config", "ok", "revision bumped");
            ("200 OK", cs.status_json())
        }
        ("POST", "/api/v1/cluster/join") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let node_id = b.get_str("node_id").unwrap_or("");
            let addr = b.get_str("address").unwrap_or("");
            let token = b.get_str("invite_token").unwrap_or("");
            let is_witness = b.get_bool("is_witness").unwrap_or(false);
            let cpath = crate::cluster::default_cluster_state_path();
            let mut cs = crate::cluster::ClusterState::load_from(&cpath);
            match cs.request_join(node_id, addr, st.version, token, is_witness).and_then(|_| cs.save_to(&cpath)) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "cluster_join", node_id, "ok", "join staged");
                    ("200 OK", cs.status_json())
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/cluster/maintenance") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let node_id = b.get_str("node_id").unwrap_or("");
            let enabled = b.get_bool("enabled").unwrap_or(true);
            let cpath = crate::cluster::default_cluster_state_path();
            let mut cs = crate::cluster::ClusterState::load_from(&cpath);
            match cs.set_maintenance(node_id, enabled).and_then(|_| cs.save_to(&cpath)) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "cluster_maintenance", node_id, "ok", if enabled { "enabled" } else { "disabled" });
                    ("200 OK", cs.status_json())
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/cluster/vips") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let id = b.get_str("id").unwrap_or("lan-vip").trim();
            let iface = b.get_str("interface").unwrap_or("eth0").trim();
            let address = b.get_str("address").unwrap_or("").trim();
            let vrid = b.get_u64("vrid").unwrap_or(51).clamp(1, 255) as u8;
            let zone = b.get_str("zone").unwrap_or("lan").trim();
            if address.is_empty() || !iface.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.')) {
                return ("400 Bad Request", obj(vec![("error", Value::String("valid interface and VIP address required".into()))]));
            }
            let cpath = crate::cluster::default_cluster_state_path();
            let mut cs = crate::cluster::ClusterState::load_from(&cpath);
            cs.vips.retain(|v| v.id != id);
            cs.vips.push(crate::cluster::VirtualIp {
                id: id.into(),
                interface: iface.into(),
                address: address.into(),
                vrid,
                zone: zone.into(),
                owner_node: cs.leader_id.clone(),
            });
            if let Err(e) = cs.save_to(&cpath) {
                return ("500 Internal Server Error", obj(vec![("error", Value::String(e))]));
            }
            st.audit.record(cid, &sess.username, sess.role.as_str(), "cluster_vip_upsert", id, "ok", address);
            ("200 OK", cs.status_json())
        }

        // ---- Phase 13 / 16: IDS/IPS (Suricata) ----
        ("GET", "/api/v1/ids") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let cfg = crate::suricata::SuricataConfig::load_from(&crate::suricata::default_ids_config_path());
            ("200 OK", cfg.to_json())
        }
        ("POST", "/api/v1/ids/config") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::suricata::default_ids_config_path();
            let mut cfg = crate::suricata::SuricataConfig::load_from(&p);
            if let Some(m) = b.get_str("mode").and_then(crate::suricata::IdsMode::parse) { cfg.mode = m; }
            if let Some(i) = b.get_str("interface") { cfg.interface = i.into(); }
            if let Some(h) = b.get_str("home_net") { cfg.home_net = h.into(); }
            if let Some(et) = b.get_bool("emerging_threats_enabled") { cfg.emerging_threats_enabled = et; }
            if let Err(e) = cfg.save_to(&p) {
                return ("500 Internal Server Error", obj(vec![("error", Value::String(e))]));
            }
            st.audit.record(cid, &sess.username, sess.role.as_str(), "ids_config", cfg.mode.as_str(), "ok", "suricata config saved");
            ("200 OK", cfg.to_json())
        }
        ("POST", "/api/v1/ids/rules") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let rule = b.get_str("rule").unwrap_or("");
            if let Err(e) = crate::suricata::SuricataConfig::validate_custom_rule(rule) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            let p = crate::suricata::default_ids_config_path();
            let mut cfg = crate::suricata::SuricataConfig::load_from(&p);
            cfg.custom_rules.push(rule.trim().into());
            let _ = cfg.save_to(&p);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "ids_rule_add", "suricata", "ok", "custom rule added");
            ("201 Created", cfg.to_json())
        }
        ("POST", "/api/v1/ids/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("ids_apply".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "ids_apply", "suricata", "ok", "applied");
                    ("200 OK", r)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        // ---- Phase 16: Threat Intelligence ----
        ("GET", "/api/v1/threat-intel") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
            ("200 OK", ti.to_json())
        }
        ("POST", "/api/v1/ai/contain") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            if !matches!(st.ai_config.mode, crate::ai::AiMode::ExplicitAutonomous | crate::ai::AiMode::HighSecurity) {
                return ("403 Forbidden", obj(vec![("error", Value::String("AI mode must be explicit_autonomous or high_security for autonomous containment".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let ip = b.get_str("ip").unwrap_or("").trim();
            if ip.is_empty() || ip == "127.0.0.1" || ip == "::1" || ip.starts_with("10.120.1.") {
                return ("403 Forbidden", obj(vec![("error", Value::String("protected management or loopback target cannot be contained by AI".into()))]));
            }
            let reason = b.get_str("reason").unwrap_or("AI bounded autonomous containment");
            let score = b.get_u64("score").unwrap_or(90).clamp(1, 100) as u32;
            let ttl = b.get_u64("ttl_secs").unwrap_or(300).clamp(30, 86400);
            let p = std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH);
            let mut ad = crate::active_defense::ActiveDefenseState::load_from(p);
            match ad.block_ip(ip, reason, "ai_autonomous", "aegis_ai", score, Some(ttl), &sess.username) {
                Ok(norm) => {
                    let _ = ad.save_to(p);
                    let sync_res = if let Some(ref sock) = st.fw_socket {
                        crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("active_defense_sync".into()))])).ok()
                    } else { None };
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "ai_contain", &norm, "ok", reason);
                    ("200 OK", obj(vec![
                        ("ok", Value::Bool(true)),
                        ("contained_ip", Value::String(norm)),
                        ("ttl_secs", Value::Number(ttl as f64)),
                        ("mode", Value::String(st.ai_config.mode.as_str().into())),
                        ("nft_sync", sync_res.unwrap_or(Value::Null)),
                    ]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/ai/contain/rollback") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let ip = b.get_str("ip").unwrap_or("").trim();
            let p = std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH);
            let mut ad = crate::active_defense::ActiveDefenseState::load_from(p);
            match ad.unblock_ip(ip, &sess.username) {
                Ok(()) => {
                    let _ = ad.save_to(p);
                    let sync_res = if let Some(ref sock) = st.fw_socket {
                        crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("active_defense_sync".into()))])).ok()
                    } else { None };
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "ai_contain_rollback", ip, "ok", "rolled back");
                    ("200 OK", obj(vec![("ok", Value::Bool(true)), ("ip", Value::String(ip.into())), ("nft_sync", sync_res.unwrap_or(Value::Null))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/auth/mfa/enroll") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            let secret = match crate::auth::generate_totp_secret() {
                Ok(s) => s,
                Err(e) => return ("500 Internal Server Error", obj(vec![("error", Value::String(e))])),
            };
            let uri = format!("otpauth://totp/AEGIS:{}?secret={secret}&issuer=AEGIS", sess.username);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "mfa_enroll", &sess.username, "ok", "totp secret generated");
            ("200 OK", obj(vec![
                ("ok", Value::Bool(true)),
                ("secret", Value::String(secret)),
                ("otpauth_uri", Value::String(uri)),
            ]))
        }
        ("GET", "/api/v1/auth/mfa/status") => {
            let sess = match require_auth(st, req, false) { Ok(s) => s, Err(e) => return e };
            ("200 OK", obj(vec![("mfa_enabled", Value::Bool(st.auth.user_mfa_enabled(&sess.username)))]))
        }
        ("POST", "/api/v1/auth/mfa/verify") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let secret = b.get_str("secret").unwrap_or("");
            let code = b.get_str("code").unwrap_or("");
            match st.auth.confirm_mfa(&sess.username, secret, code) {
                Ok(recovery_codes) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "mfa_verify", &sess.username, "ok", "totp verified and MFA enabled");
                    ("200 OK", obj(vec![
                        ("ok", Value::Bool(true)),
                        ("verified", Value::Bool(true)),
                        ("mfa_enabled", Value::Bool(true)),
                        ("recovery_codes", Value::Array(recovery_codes.into_iter().map(Value::String).collect())),
                    ]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("ok", Value::Bool(false)), ("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/auth/mfa/recovery/regenerate") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let pw = b.get_str("password").unwrap_or("");
            match st.auth.regenerate_recovery_codes(&sess.username, pw) {
                Ok(codes) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "mfa_recovery_regen", &sess.username, "ok", "recovery codes regenerated");
                    ("200 OK", obj(vec![("ok", Value::Bool(true)), ("recovery_codes", Value::Array(codes.into_iter().map(Value::String).collect()))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/auth/mfa/disable") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            match st.auth.disable_mfa(&sess.username) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "mfa_disable", &sess.username, "ok", "mfa disabled");
                    ("200 OK", obj(vec![("ok", Value::Bool(true)), ("mfa_enabled", Value::Bool(false))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/downloads") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", list_download_artifacts())
        }
        ("GET", "/api/v1/geoip/connections") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let ct_path = std::path::Path::new("/proc/net/nf_conntrack");
            let available = ct_path.exists();
            let raw = std::fs::read_to_string(ct_path).unwrap_or_default();
            let mut items = Vec::new();
            for line in raw.lines().take(100) {
                let mut src = ""; let mut dst = ""; let mut proto = "tcp";
                for tok in line.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("src=") { if src.is_empty() { src = v; } }
                    else if let Some(v) = tok.strip_prefix("dst=") { if dst.is_empty() { dst = v; } }
                    else if matches!(tok, "tcp" | "udp" | "icmp") { proto = tok; }
                }
                if !dst.is_empty() {
                    let (country, asn, org) = crate::ipam::lookup_geoip_asn(dst);
                    items.push(obj(vec![
                        ("src", Value::String(src.into())),
                        ("dst", Value::String(dst.into())),
                        ("protocol", Value::String(proto.into())),
                        ("country", Value::String(country.into())),
                        ("asn", Value::String(asn.into())),
                        ("org", Value::String(org.into())),
                    ]));
                }
            }
            ("200 OK", obj(vec![
                ("conntrack_available", Value::Bool(available)),
                ("capability_status", Value::String(if available { "available" } else { "unavailable" }.into())),
                ("total", Value::Number(items.len() as f64)),
                ("connections", Value::Array(items)),
            ]))
        }
        ("GET", "/api/v1/adaptive-defense") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let mut ad = crate::adaptive_defense::AdaptiveDefenseState::load_from(&crate::adaptive_defense::default_adaptive_path());
            ad.expire_rules(crate::auth::now_epoch());
            ("200 OK", ad.to_json())
        }
        ("POST", "/api/v1/adaptive-defense/config") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::adaptive_defense::default_adaptive_path();
            let mut ad = crate::adaptive_defense::AdaptiveDefenseState::load_from(&p);
            if let Some(m) = b.get_str("mode") { ad.config.mode = crate::adaptive_defense::AdaptiveMode::parse(m); }
            if let Some(x) = b.get_u64("baseline_pps") { ad.config.baseline_pps = x.max(10); }
            if let Some(x) = b.get("burst_multiplier").and_then(|v| v.as_f64()) { ad.config.burst_multiplier = x.clamp(1.2, 20.0); }
            if let Some(x) = b.get_u64("min_confidence") { ad.config.min_confidence = (x as u8).clamp(30, 99); }
            if let Some(x) = b.get_u64("default_ttl_secs") { ad.config.default_ttl_secs = x.clamp(30, 86400); }
            if let Some(x) = b.get_bool("xdp_acceleration_enabled") { ad.config.xdp_acceleration_enabled = x; }
            if let Some(x) = b.get_bool("emergency_stop") { ad.config.emergency_stop = x; }
            if let Some(u) = b.get_bool("upstream_enabled") {
                ad.upstream_enabled = u;
                ad.upstream_status = if u { "configured".into() } else { "disabled".into() };
            }
            if let Err(e) = ad.save_to(&p) {
                return ("500 Internal Server Error", obj(vec![("error", Value::String(e))]));
            }
            st.audit.record(cid, &sess.username, sess.role.as_str(), "adaptive_defense_config", "adaptive_defense", "ok", ad.config.mode.as_str());
            ("200 OK", ad.to_json())
        }
        ("POST", "/api/v1/adaptive-defense/evaluate") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let sig = crate::adaptive_defense::TrafficSignalSnapshot::from_json(&b);
            let p = crate::adaptive_defense::default_adaptive_path();
            let mut ad = crate::adaptive_defense::AdaptiveDefenseState::load_from(&p);
            let eval = ad.evaluate_signal(&sig, crate::auth::now_epoch());
            if let Err(e) = ad.save_to(&p) {
                return ("500 Internal Server Error", obj(vec![("error", Value::String(e))]));
            }
            if eval.get_bool("auto_mitigated") == Some(true) {
                if let Some(ref sock) = st.fw_socket {
                    let _ = crate::ipc::call_agent(sock, &obj(vec![
                        ("op", Value::String("adaptive_defense_sync".into())),
                        ("correlation_id", Value::String(cid.into())),
                    ]));
                }
            }
            ("200 OK", obj(vec![("evaluation", eval), ("state", crate::adaptive_defense::AdaptiveDefenseState::load_from(&p).to_json())]))
        }
        ("POST", "/api/v1/adaptive-defense/mitigate") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::adaptive_defense::default_adaptive_path();
            let mut ad = crate::adaptive_defense::AdaptiveDefenseState::load_from(&p);
            let action = crate::adaptive_defense::MitigationAction::parse(b.get_str("action").unwrap_or("rate_limit"));
            let res = ad.add_mitigation(
                b.get_str("evidence").unwrap_or("manual_operator"),
                b.get_str("service").unwrap_or("general"),
                b.get_str("interface").unwrap_or("ens18"),
                b.get_str("protocol").unwrap_or("tcp"),
                b.get_u64("dst_port").unwrap_or(0) as u16,
                b.get_str("src_ip").unwrap_or(""),
                action,
                b.get_u64("rate_limit_pps").unwrap_or(500) as u32,
                b.get_u64("ttl_secs").unwrap_or(ad.config.default_ttl_secs),
                b.get_u64("risk").unwrap_or(75) as u8,
                b.get_u64("confidence").unwrap_or(80) as u8,
                &sess.username,
                crate::auth::now_epoch(),
            );
            if let Err(e) = res.and_then(|_| ad.save_to(&p)) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![
                ("op", Value::String("adaptive_defense_sync".into())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r.get("data").cloned().unwrap_or_else(|| ad.to_json())),
                Err(e) => ("500 Internal Server Error", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/adaptive-defense/rollback") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let id = b.get_str("id").unwrap_or("");
            let p = crate::adaptive_defense::default_adaptive_path();
            let mut ad = crate::adaptive_defense::AdaptiveDefenseState::load_from(&p);
            if let Err(e) = ad.rollback_rule(id).and_then(|_| ad.save_to(&p)) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![
                ("op", Value::String("adaptive_defense_sync".into())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r.get("data").cloned().unwrap_or_else(|| ad.to_json())),
                Err(e) => ("500 Internal Server Error", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/adaptive-defense/emergency-stop") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let p = crate::adaptive_defense::default_adaptive_path();
            let mut ad = crate::adaptive_defense::AdaptiveDefenseState::load_from(&p);
            ad.emergency_stop();
            if let Err(e) = ad.save_to(&p) {
                return ("500 Internal Server Error", obj(vec![("error", Value::String(e))]));
            }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![
                ("op", Value::String("adaptive_defense_sync".into())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r.get("data").cloned().unwrap_or_else(|| ad.to_json())),
                Err(e) => ("500 Internal Server Error", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/adaptive-defense/ha-export") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let ad = crate::adaptive_defense::AdaptiveDefenseState::load_from(&crate::adaptive_defense::default_adaptive_path());
            ("200 OK", ad.export_ha_sync())
        }
        ("POST", "/api/v1/adaptive-defense/ha-sync") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::adaptive_defense::default_adaptive_path();
            let mut ad = crate::adaptive_defense::AdaptiveDefenseState::load_from(&p);
            match ad.apply_ha_sync(&b).and_then(|n| ad.save_to(&p).map(|_| n)) {
                Ok(n) => ("200 OK", obj(vec![("ok", Value::Bool(true)), ("synced_rules", Value::Number(n as f64)), ("generation", Value::Number(ad.generation as f64))])),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/endpoint-guardian/devices") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let eg = crate::endpoint_guardian::EndpointGuardianState::load_from(&crate::endpoint_guardian::default_endpoint_guardian_path());
            ("200 OK", eg.to_json())
        }
        ("POST", "/api/v1/endpoint-guardian/enroll") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::endpoint_guardian::default_endpoint_guardian_path();
            let mut eg = crate::endpoint_guardian::EndpointGuardianState::load_from(&p);
            let dev = crate::endpoint_guardian::EndpointDevice {
                device_id: b.get_str("device_id").unwrap_or("").into(),
                hostname: b.get_str("hostname").unwrap_or("").into(),
                ip_addr: b.get_str("ip_addr").unwrap_or("").into(),
                os_name: b.get_str("os_name").unwrap_or("Linux").into(),
                os_version: b.get_str("os_version").unwrap_or("").into(),
                agent_version: b.get_str("agent_version").unwrap_or(st.version).into(),
                disk_encrypted: b.get_bool("disk_encrypted").unwrap_or(false),
                updates_pending: b.get_u64("updates_pending").unwrap_or(0) as u32,
                quarantined: false,
                quarantine_expires_at: None,
                enforcement_state: crate::endpoint_guardian::EnforcementState::Released,
                revoked: false,
                last_seen: crate::auth::now_epoch(),
            };
            let did = dev.device_id.clone();
            if let Err(e) = eg.enroll(dev).and_then(|_| eg.save_to(&p)) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            st.audit.record(cid, &sess.username, sess.role.as_str(), "endpoint_enroll", &did, "ok", "enrolled");
            ("200 OK", eg.to_json())
        }
        ("POST", "/api/v1/endpoint-guardian/quarantine") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let did = b.get_str("device_id").unwrap_or("");
            let q = b.get_bool("quarantined").unwrap_or(true);
            let ip_opt = b.get_str("ip_addr");
            let ttl_opt = b.get_u64("ttl_secs");
            let p = crate::endpoint_guardian::default_endpoint_guardian_path();
            let mut eg = crate::endpoint_guardian::EndpointGuardianState::load_from(&p);
            if let Err(e) = eg.set_quarantine_with_ttl(did, q, ip_opt, ttl_opt).and_then(|_| eg.save_to(&p)) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(
                sock,
                &obj(vec![
                    ("op", Value::String("endpoint_guardian_sync".into())),
                    ("correlation_id", Value::String(cid.into())),
                ]),
            ) {
                Ok(r) => {
                    let out = r.get("data").cloned().unwrap_or_else(|| eg.to_json());
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "endpoint_quarantine", did, "ok", if q { "applied" } else { "released" });
                    ("200 OK", out)
                }
                Err(e) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "endpoint_quarantine", did, "failed", &e);
                    ("500 Internal Server Error", obj(vec![("error", Value::String(e)), ("enforcement_state", Value::String("failed".into()))]))
                }
            }
        }
        ("POST", "/api/v1/endpoint-guardian/reconcile") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(
                sock,
                &obj(vec![
                    ("op", Value::String("endpoint_guardian_reconcile".into())),
                    ("correlation_id", Value::String(cid.into())),
                ]),
            ) {
                Ok(r) => ("200 OK", r.get("data").cloned().unwrap_or(r)),
                Err(e) => ("500 Internal Server Error", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/local-manager/appliances") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let lm = crate::local_manager::LocalManagerState::load_from(&crate::local_manager::default_local_manager_path());
            ("200 OK", lm.to_json())
        }
        ("POST", "/api/v1/local-manager/appliances") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::local_manager::default_local_manager_path();
            let mut lm = crate::local_manager::LocalManagerState::load_from(&p);
            let app = crate::local_manager::ManagedAppliance {
                id: b.get_str("id").unwrap_or("").into(),
                name: b.get_str("name").unwrap_or("").into(),
                site: b.get_str("site").unwrap_or("default").into(),
                endpoint: b.get_str("endpoint").unwrap_or("").into(),
                version: b.get_str("version").unwrap_or(st.version).into(),
                config_hash: b.get_str("config_hash").unwrap_or("").into(),
                expected_hash: b.get_str("expected_hash").unwrap_or("").into(),
                last_seen: crate::auth::now_epoch(),
            };
            let aid = app.id.clone();
            if let Err(e) = lm.enroll(app).and_then(|_| lm.save_to(&p)) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            st.audit.record(cid, &sess.username, sess.role.as_str(), "local_manager_enroll", &aid, "ok", "enrolled");
            ("200 OK", lm.to_json())
        }
        ("GET", "/api/v1/connect/ast") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::connect::ast_profile_json())
        }
        ("GET", "/api/v1/connect/peers") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let cs = crate::connect::ConnectServerState::load_from(&crate::connect::default_connect_server_path());
            ("200 OK", cs.to_json())
        }
        ("POST", "/api/v1/connect/invite") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let p = crate::connect::default_connect_server_path();
            let mut cs = crate::connect::ConnectServerState::load_from(&p);
            match cs.create_invite(900).and_then(|tok| cs.save_to(&p).map(|_| tok)) {
                Ok(tok) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "connect_invite", "ast", "ok", "invite issued");
                    ("200 OK", obj(vec![("ok", Value::Bool(true)), ("invite_token", Value::String(tok))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/connect/enroll") => {
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let tok = b.get_str("invite_token").unwrap_or("");
            let dev = b.get_str("device_name").unwrap_or("aegis-client");
            let pk = b.get_str("public_key").unwrap_or("");
            let mode = b.get_str("tunnel_mode").unwrap_or("split");
            let p = crate::connect::default_connect_server_path();
            let mut cs = crate::connect::ConnectServerState::load_from(&p);
            match cs.enroll_peer(tok, dev, pk, mode).and_then(|peer| cs.save_to(&p).map(|_| peer)) {
                Ok(peer) => ("200 OK", peer.to_json()),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/connect/revoke") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let did = b.get_str("device_id").unwrap_or("");
            let p = crate::connect::default_connect_server_path();
            let mut cs = crate::connect::ConnectServerState::load_from(&p);
            match cs.revoke_peer(did).and_then(|_| cs.save_to(&p)) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "connect_revoke", did, "ok", "revoked");
                    ("200 OK", obj(vec![("ok", Value::Bool(true)), ("device_id", Value::String(did.into()))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/threat-exchange/public/indicators.txt") => {
            let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
            let body = ti.public_exchange_indicators().join("\n");
            return ("200 OK", obj(vec![("format", Value::String("txt".into())), ("indicators_txt", Value::String(body))]));
        }
        ("GET", "/api/v1/threat-exchange/public/indicators.json") => {
            let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
            let pub_ips = ti.public_exchange_indicators();
            ("200 OK", obj(vec![
                ("service", Value::String("AEGIS Threat Exchange Public Feed".into())),
                ("private_rfc1918_filtered", Value::Bool(true)),
                ("count", Value::Number(pub_ips.len() as f64)),
                ("indicators", Value::Array(pub_ips.into_iter().map(Value::String).collect())),
            ]))
        }
        ("GET", "/api/v1/threat-exchange/indicators") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
            let pub_ips = ti.public_exchange_indicators();
            ("200 OK", obj(vec![
                ("service", Value::String("AEGIS Threat Exchange".into())),
                ("public_publishing_enabled", Value::Bool(false)),
                ("private_rfc1918_filtered", Value::Bool(true)),
                ("count", Value::Number(pub_ips.len() as f64)),
                ("indicators", Value::Array(pub_ips.into_iter().map(Value::String).collect())),
            ]))
        }
        ("GET", "/api/v1/threat-exchange/stats") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
            let pub_ips = ti.public_exchange_indicators();
            ("200 OK", obj(vec![
                ("service", Value::String("AEGIS Threat Exchange".into())),
                ("total_local_ip_indicators", Value::Number(ti.blocked_ips.len() as f64)),
                ("publishable_public_ip_indicators", Value::Number(pub_ips.len() as f64)),
                ("public_publishing_enabled", Value::Bool(false)),
            ]))
        }
        ("POST", "/api/v1/threat-exchange/approve") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let ip = b.get_str("ip").unwrap_or("").trim();
            if !crate::threat_intel::is_public_routable_ip(ip) {
                return ("400 Bad Request", obj(vec![("error", Value::String("only public routable IPv4/IPv6 indicators allowed in Threat Exchange".into()))]));
            }
            let p = crate::threat_intel::default_threat_intel_path();
            let mut ti = crate::threat_intel::ThreatIntelState::load_from(&p);
            if let Err(e) = ti.add_indicator("ip", ip).and_then(|_| ti.save_to(&p)) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            st.audit.record(cid, &sess.username, sess.role.as_str(), "threat_exchange_approve", ip, "ok", "approved");
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("ip", Value::String(ip.into()))]))
        }
        ("POST", "/api/v1/threat-exchange/retract") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let ip = b.get_str("ip").unwrap_or("").trim();
            let p = crate::threat_intel::default_threat_intel_path();
            let mut ti = crate::threat_intel::ThreatIntelState::load_from(&p);
            ti.blocked_ips.remove(ip);
            let _ = ti.save_to(&p);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "threat_exchange_retract", ip, "ok", "retracted");
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("ip", Value::String(ip.into()))]))
        }
        ("POST", "/api/v1/threat-intel/indicators") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::threat_intel::default_threat_intel_path();
            let mut ti = crate::threat_intel::ThreatIntelState::load_from(&p);
            match ti.add_indicator(b.get_str("kind").unwrap_or(""), b.get_str("value").unwrap_or("")) {
                Ok(()) => {
                    let _ = ti.save_to(&p);
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "ti_indicator_add", "threat_intel", "ok", "indicator added");
                    ("201 Created", ti.to_json())
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        // ---- Phase 17.3: Cloudflare Integration (real forms, separate tokens, cloudflared probe) ----
        ("GET", "/api/v1/cloudflare") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let cfg = crate::cloudflare::CloudflareConfig::load_from(&crate::cloudflare::default_cloudflare_config_path());
            let has_tok = st.store.get_secret("cloudflare_api_token").ok().flatten().is_some();
            let has_ttok = st.store.get_secret("cloudflare_tunnel_token").ok().flatten().is_some();
            ("200 OK", cfg.to_json(has_tok, has_ttok))
        }
        ("POST", "/api/v1/cloudflare/config") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::cloudflare::default_cloudflare_config_path();
            let mut cfg = crate::cloudflare::CloudflareConfig::load_from(&p);
            if let Some(en) = b.get_bool("enabled") { cfg.enabled = en; }
            if let Some(a) = b.get_str("account_id") { cfg.account_id = a.trim().into(); }
            if let Some(z) = b.get_str("zone_id") { cfg.zone_id = z.trim().into(); }
            if let Some(t) = b.get_str("tunnel_id") { cfg.tunnel_id = t.trim().into(); }
            if let Some(h) = b.get_str("tunnel_hostname") { cfg.tunnel_hostname = h.trim().into(); }
            if let Some(tm) = b.get_str("tls_mode") { cfg.tls_mode = tm.trim().into(); }
            if let Some(iv) = b.get_u64("sync_interval_secs") { cfg.sync_interval_secs = iv.clamp(30, 86400); }
            if let Some(g) = b.get_bool("gateway_enabled") { cfg.gateway_enabled = g; }
            if let Some(w) = b.get_bool("waf_enabled") { cfg.waf_enabled = w; }
            if let Some(d) = b.get_bool("dns_sync_enabled") { cfg.dns_sync_enabled = d; }
            if let Some(zt) = b.get_bool("zero_trust_enabled") { cfg.zero_trust_enabled = zt; }
            if let Some(wp) = b.get_bool("warp_enabled") { cfg.warp_enabled = wp; }
            if let Some(pn) = b.get_str("permissions_note") { cfg.permissions_note = pn.into(); }
            if let Some(tok) = b.get_str("api_token") {
                if !tok.trim().is_empty() { let _ = st.store.set_secret("cloudflare_api_token", tok.trim()); }
            }
            if let Some(ttok) = b.get_str("tunnel_token") {
                if !ttok.trim().is_empty() { let _ = st.store.set_secret("cloudflare_tunnel_token", ttok.trim()); }
            }
            cfg.last_status = if cfg.enabled { "configured".into() } else { "disabled".into() };
            let _ = cfg.save_to(&p);
            let has_tok = st.store.get_secret("cloudflare_api_token").ok().flatten().is_some();
            let has_ttok = st.store.get_secret("cloudflare_tunnel_token").ok().flatten().is_some();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "cloudflare_config", "cloudflare", "ok", "config saved (tokens redacted)");
            ("200 OK", cfg.to_json(has_tok, has_ttok))
        }
        ("POST", "/api/v1/cloudflare/test") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Some(tok) = st.store.get_secret("cloudflare_api_token").ok().flatten() else {
                return ("400 Bad Request", obj(vec![("error", Value::String("Nenhum Cloudflare API Token configurado".into()))]));
            };
            let p = crate::cloudflare::default_cloudflare_config_path();
            let mut cfg = crate::cloudflare::CloudflareConfig::load_from(&p);
            match crate::cloudflare::verify_token(&tok) {
                Ok(raw) => {
                    let parsed = json::parse(&raw).unwrap_or_else(|_| obj(vec![("raw", Value::String(raw))]));
                    let ok = parsed.get_bool("success").unwrap_or(false);
                    cfg.last_test_ok = Some(ok);
                    cfg.last_sync = Some(crate::auth::now_epoch());
                    cfg.last_status = if ok { "connected".into() } else { "auth_error".into() };
                    cfg.last_error = if ok { String::new() } else { "Token rejeitado pela API Cloudflare".into() };
                    let _ = cfg.save_to(&p);
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "cloudflare_test", "cloudflare", if ok { "ok" } else { "error" }, "token verify");
                    ("200 OK", obj(vec![("ok", Value::Bool(ok)), ("result", parsed)]))
                }
                Err(e) => {
                    cfg.last_test_ok = Some(false);
                    cfg.last_status = "error".into();
                    cfg.last_error = e.clone();
                    let _ = cfg.save_to(&p);
                    ("502 Bad Gateway", obj(vec![("ok", Value::Bool(false)), ("error", Value::String(e))]))
                }
            }
        }
        ("POST", "/api/v1/cloudflare/discover") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Some(tok) = st.store.get_secret("cloudflare_api_token").ok().flatten() else {
                return ("400 Bad Request", obj(vec![("error", Value::String("Configure o Cloudflare API Token primeiro".into()))]));
            };
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let kind = b.get_str("kind").unwrap_or("zones");
            let cfg = crate::cloudflare::CloudflareConfig::load_from(&crate::cloudflare::default_cloudflare_config_path());
            let res = match kind {
                "accounts" => crate::cloudflare::discover_accounts(&tok),
                "zones" => crate::cloudflare::discover_zones(&tok),
                "tunnels" => crate::cloudflare::list_tunnels(&tok, b.get_str("account_id").unwrap_or(&cfg.account_id)),
                _ => Err("Tipo inválido (use accounts|zones|tunnels)".into()),
            };
            st.audit.record(cid, &sess.username, sess.role.as_str(), "cloudflare_discover", kind, if res.is_ok() { "ok" } else { "error" }, "read-only API discovery");
            match res {
                Ok(v) => ("200 OK", v),
                Err(e) => ("502 Bad Gateway", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/cloudflare/connector") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let action = b.get_str("action").unwrap_or("status");
            match crate::cloudflare::connector_control(action) {
                Ok(v) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "cloudflared_ctl", action, "ok", "connector control");
                    ("200 OK", v)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/cloudflare/revoke") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let _ = st.store.remove_secret("cloudflare_api_token");
            let _ = st.store.remove_secret("cloudflare_tunnel_token");
            let p = crate::cloudflare::default_cloudflare_config_path();
            let mut cfg = crate::cloudflare::CloudflareConfig::load_from(&p);
            cfg.enabled = false;
            cfg.last_test_ok = None;
            cfg.last_status = "revoked".into();
            cfg.last_error = String::new();
            let _ = cfg.save_to(&p);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "cloudflare_revoke", "cloudflare", "ok", "tokens revoked locally");
            ("200 OK", cfg.to_json(false, false))
        }

        // ---- Phase 16: VPN (WireGuard / IPsec / OpenVPN) ----
        ("GET", "/api/v1/vpn") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let vp = crate::vpn::VpnState::load_from(&crate::vpn::default_vpn_state_path());
            let mut m = vp.to_json().as_object().cloned().unwrap_or_default();
            m.insert("rendered_wireguard_conf".into(), Value::String(vp.render_wireguard_conf()));
            ("200 OK", Value::Object(m))
        }
        ("POST", "/api/v1/vpn/peers") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::vpn::default_vpn_state_path();
            let mut vp = crate::vpn::VpnState::load_from(&p);
            match vp.add_peer(
                b.get_str("name").unwrap_or(""),
                b.get_str("public_key").unwrap_or(""),
                b.get_str("allowed_ips").unwrap_or(""),
                b.get_str("endpoint").unwrap_or(""),
            ) {
                Ok(()) => {
                    let _ = vp.save_to(&p);
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "vpn_peer_add", "wireguard", "ok", "peer added");
                    ("201 Created", vp.to_json())
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/vpn/apply") | ("POST", "/api/v1/vpn/down") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            let action = if req.path.ends_with("/down") { "down" } else { "apply" };
            match crate::ipc::call_agent(sock, &obj(vec![
                ("op", Value::String("vpn_apply".into())),
                ("action", Value::String(action.into())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "vpn_apply", "wireguard", "ok", action);
                    ("200 OK", r)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/quantum") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::quantum::status_json(crate::quantum::SecurityProfile::Balanced))
        }
        ("POST", "/api/v1/quantum/test") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            let caps = crate::quantum::probe_capabilities();
            let mut mldsa_ok = false;
            if caps.ml_dsa_65 {
                let tmp = std::env::temp_dir();
                let kp = tmp.join("aegis_q_ephem.key");
                let pp = tmp.join("aegis_q_ephem.pub");
                let msg = tmp.join("aegis_q_msg.bin");
                let sig = tmp.join("aegis_q_msg.sig");
                let _ = std::fs::write(&msg, b"AEGIS-AGP-Q-SELF-TEST");
                let g = std::process::Command::new("openssl").args(["genpkey", "-algorithm", "ML-DSA-65", "-out", &kp.display().to_string()]).output();
                if g.map(|o| o.status.success()).unwrap_or(false) {
                    let _ = std::process::Command::new("openssl").args(["pkey", "-in", &kp.display().to_string(), "-pubout", "-out", &pp.display().to_string()]).output();
                    if crate::quantum::mldsa65_sign(&kp, &msg, &sig).is_ok() && crate::quantum::mldsa65_verify(&pp, &msg, &sig).is_ok() {
                        mldsa_ok = true;
                    }
                }
                let _ = std::fs::remove_file(&kp); let _ = std::fs::remove_file(&pp);
                let _ = std::fs::remove_file(&msg); let _ = std::fs::remove_file(&sig);
            }
            let mut tls_group = String::new();
            let mut tls_ok = false;
            if let Ok(so) = std::process::Command::new("sh")
                .args(["-c", "printf 'Q\\n' | openssl s_client -connect 127.0.0.1:443 -groups X25519MLKEM768 2>/dev/null | grep -E 'Negotiated TLS1.3 group|Server Temp Key' | head -n 1"])
                .output()
            {
                let txt = String::from_utf8_lossy(&so.stdout).trim().to_string();
                if !txt.is_empty() {
                    tls_ok = txt.contains("X25519MLKEM768") || txt.contains("MLKEM");
                    tls_group = txt;
                }
            }
            st.audit.record(cid, &sess.username, sess.role.as_str(), "quantum_test", "pqc", if mldsa_ok { "ok" } else { "partial" }, &caps.openssl_version);
            ("200 OK", obj(vec![
                ("ok", Value::Bool(caps.x25519_mlkem768 && mldsa_ok)),
                ("openssl_version", Value::String(caps.openssl_version)),
                ("x25519_mlkem768_available", Value::Bool(caps.x25519_mlkem768)),
                ("ml_dsa_65_ephemeral_sign_verify", Value::Bool(mldsa_ok)),
                ("ed25519_available", Value::Bool(caps.ed25519)),
                ("tls_hybrid_negotiated", Value::Bool(tls_ok)),
                ("negotiated_tls_group", Value::String(tls_group)),
            ]))
        }
        ("POST", "/api/v1/protocols/control") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            let id = b.get_str("id").unwrap_or("");
            let action = b.get_str("action").unwrap_or("status");
            match crate::ipc::call_agent(sock, &obj(vec![
                ("op", Value::String("protocol_ctl".into())),
                ("id", Value::String(id.into())),
                ("action", Value::String(action.into())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/lb") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let cfg = crate::lb::load_config();
            let rendered = crate::lb::render_haproxy_cfg(&cfg).unwrap_or_default();
            ("200 OK", obj(vec![("config", cfg), ("rendered_haproxy_cfg", Value::String(rendered))]))
        }
        ("GET", "/api/v1/lb/stats") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let mut raw_csv = String::new();
            let mut ok = false;
            if let Ok(mut s) = std::net::TcpStream::connect_timeout(&"127.0.0.1:8404".parse().unwrap(), std::time::Duration::from_millis(800)) {
                let _ = s.write_all(b"GET /stats;csv HTTP/1.0\r\nHost: localhost\r\n\r\n");
                let mut buf = String::new();
                if s.read_to_string(&mut buf).is_ok() {
                    if let Some((_, body)) = buf.split_once("\r\n\r\n") {
                        raw_csv = body.to_string();
                        ok = !raw_csv.is_empty();
                    }
                }
            }
            ("200 OK", obj(vec![("ok", Value::Bool(ok)), ("csv", Value::String(raw_csv))]))
        }
        ("POST", "/api/v1/lb") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            if let Err(e) = crate::lb::render_haproxy_cfg(&b) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            match crate::lb::save_config(&b) {
                Ok(saved) => { st.audit.record(cid, &sess.username, sess.role.as_str(), "lb_save", "haproxy", "ok", "saved"); ("200 OK", saved) }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/lb/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("lb_apply".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => ("200 OK", r),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/protocols") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", obj(vec![
                ("agp_version", Value::String(crate::agp::AGP_VERSION.into())),
                ("agl_version", Value::String("1.0".into())),
                ("protocols_toml", Value::String(crate::quantum::load_protocols_toml())),
                ("quantum", crate::quantum::status_json(crate::quantum::SecurityProfile::Balanced)),
            ]))
        }

        // ---- Phase 16: Security Operations Center (deterministic score) ----
        ("GET", "/api/v1/soc") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let ids = crate::suricata::SuricataConfig::load_from(&crate::suricata::default_ids_config_path()).to_json();
            let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
            let cs = crate::cluster::ClusterState::load_from(&crate::cluster::default_cluster_state_path());
            let pqc = crate::quantum::probe_capabilities();
            let tls_ok = st.data_dir.join("tls/server.crt").exists();
            let score = crate::soc::compute_security_score(
                !st.auth.needs_setup(),
                tls_ok,
                pqc.x25519_mlkem768 && pqc.ml_dsa_65 && pqc.ed25519,
                cs.quorum_ok,
                ids.get_bool("service_active").unwrap_or(false),
                ti.blocked_ips.len() + ti.blocked_domains.len(),
            );
            ("200 OK", obj(vec![
                ("security_score", score),
                ("ids", ids),
                ("threat_intel_counts", obj(vec![
                    ("ips", Value::Number(ti.blocked_ips.len() as f64)),
                    ("domains", Value::Number(ti.blocked_domains.len() as f64)),
                ])),
                ("cluster_quorum_ok", Value::Bool(cs.quorum_ok)),
                ("agp_version", Value::String(crate::agp::AGP_VERSION.into())),
            ]))
        }

        // ---- Phase 17: On-Premises Enterprise (Multi-WAN/SD-WAN, IPAM, Topology, NAC, Captive, QoS, Monitoring, Migration) ----
        ("GET", "/api/v1/sdwan") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let sw = crate::sdwan::MultiWanState::load_from(&crate::sdwan::default_sdwan_path());
            ("200 OK", sw.to_json())
        }
        ("POST", "/api/v1/sdwan/links") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::sdwan::default_sdwan_path();
            let mut sw = crate::sdwan::MultiWanState::load_from(&p);
            let link = crate::sdwan::WanLink {
                id: b.get_str("id").unwrap_or("").into(),
                interface: b.get_str("interface").unwrap_or("").into(),
                mode: b.get_str("mode").unwrap_or("dhcp").into(),
                gateway: b.get_str("gateway").unwrap_or("").into(),
                ipv6_enabled: b.get_bool("ipv6_enabled").unwrap_or(false),
                vlan_id: b.get_u64("vlan_id").map(|n| n as u16),
                mtu: b.get_u64("mtu").unwrap_or(1500) as u16,
                mss_clamp: b.get_u64("mss_clamp").map(|n| n as u16),
                weight: b.get_u64("weight").unwrap_or(1) as u8,
                priority: b.get_u64("priority").unwrap_or(10) as u8,
                monitors: vec!["1.1.1.1".into(), "9.9.9.9".into()],
                latency_ms: b.get("latency_ms").and_then(|n| n.as_f64()).unwrap_or(0.0),
                jitter_ms: b.get("jitter_ms").and_then(|n| n.as_f64()).unwrap_or(0.0),
                packet_loss_pct: b.get("packet_loss_pct").and_then(|n| n.as_f64()).unwrap_or(0.0),
                up: b.get_bool("up").unwrap_or(b.get_bool("healthy").unwrap_or(true)),
                enabled: b.get_bool("enabled").unwrap_or(true),
            };
            match sw.upsert_link(link) {
                Ok(()) => {
                    let _ = sw.evaluate_failover(now_epoch());
                    let _ = sw.save_to(&p);
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "sdwan_link_upsert", "sdwan", "ok", "multi-wan link saved");
                    ("200 OK", sw.to_json())
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/sdwan/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let b = parse_body_json(req).unwrap_or_else(|_| obj(vec![]));
            let mode = if b.get_str("mode").unwrap_or("failover") == "load_balance" { "load_balance" } else { "failover" };
            let p = crate::sdwan::default_sdwan_path();
            let mut sw = crate::sdwan::MultiWanState::load_from(&p);
            let _ = sw.evaluate_failover(now_epoch());
            let _ = sw.save_to(&p);
            if let Some(ref sock) = st.fw_socket {
                let links_j: Vec<Value> = sw.links.iter().filter(|l| l.enabled).map(|l| obj(vec![
                    ("interface", Value::String(l.interface.clone())),
                    ("gateway", Value::String(l.gateway.clone())),
                    ("weight", Value::Number(l.weight as f64)),
                    ("healthy", Value::Bool(l.up)),
                ])).collect();
                let payload = obj(vec![
                    ("op", Value::String("network_multiwan_apply".into())),
                    ("correlation_id", Value::String(cid.into())),
                    ("mode", Value::String(mode.into())),
                    ("links", Value::Array(links_j)),
                ]);
                match crate::ipc::call_agent(sock, &payload) {
                    Ok(res) => {
                        st.audit.record(cid, &sess.username, sess.role.as_str(), "sdwan_apply", mode, "ok", "applied");
                        ("200 OK", obj(vec![("ok", Value::Bool(true)), ("mode", Value::String(mode.into())), ("sdwan", sw.to_json()), ("result", res)]))
                    }
                    Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
                }
            } else {
                ("200 OK", obj(vec![("ok", Value::Bool(true)), ("mode", Value::String(mode.into())), ("sdwan", sw.to_json())]))
            }
        }
        ("GET", "/api/v1/ipam") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let ipam = crate::ipam::IpamState::load_from(&crate::ipam::default_ipam_path());
            ("200 OK", ipam.to_json())
        }
        ("POST", "/api/v1/ipam/reservations") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::ipam::default_ipam_path();
            let mut ipam = crate::ipam::IpamState::load_from(&p);
            match ipam.add_reservation(
                b.get_str("ip").unwrap_or(""),
                b.get_str("mac").unwrap_or(""),
                b.get_str("hostname").unwrap_or(""),
                b.get_u64("vlan_id").map(|n| n as u16),
            ) {
                Ok(conflict) => {
                    let _ = ipam.save_to(&p);
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "ipam_reserve", "ipam", "ok", if conflict { "reserved with conflict" } else { "reserved" });
                    ("201 Created", obj(vec![("conflict", Value::Bool(conflict)), ("ipam", ipam.to_json())]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/topology") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", obj(vec![
                ("interfaces", Value::Array(discover_interfaces().into_iter().map(|i| i.to_json()).collect())),
                ("neighbors", Value::Array(crate::ipam::discover_arp_neighbors())),
                ("mode", Value::String("on_premises_local".into())),
                ("zero_tracking", Value::Bool(true)),
            ]))
        }
        ("GET", "/api/v1/access-control") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let ac = crate::access_control::AccessControlState::load_from(&crate::access_control::default_access_control_path());
            ("200 OK", ac.to_json())
        }
        ("POST", "/api/v1/access-control/vouchers") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::access_control::default_access_control_path();
            let mut ac = crate::access_control::AccessControlState::load_from(&p);
            match ac.generate_voucher(b.get_u64("ttl_minutes").unwrap_or(60), b.get_u64("max_mbps").unwrap_or(20) as u32) {
                Ok(v) => {
                    let _ = ac.save_to(&p);
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "captive_voucher", "nac", "ok", "voucher issued");
                    ("201 Created", obj(vec![("code", Value::String(v.code)), ("expires_at", Value::Number(v.expires_at as f64)), ("max_mbps", Value::Number(v.max_mbps as f64))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/performance/profiles") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let ps = crate::performance::PerformanceState::load_from(&crate::performance::default_performance_path());
            ("200 OK", ps.to_json())
        }
        ("POST", "/api/v1/performance/profiles") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let Some(pid) = b.get_str("profile").and_then(crate::performance::PerformanceProfileId::parse) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("profile must be essential|balanced|advanced_security|high_throughput|enterprise_protection".into()))]));
            };
            let path = crate::performance::default_performance_path();
            let mut ps = crate::performance::PerformanceState::load_from(&path);
            if let Err(e) = ps.apply(pid, &sess.username) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            if let Err(e) = ps.save_to(&path) {
                return ("500 Internal Server Error", obj(vec![("error", Value::String(e))]));
            }
            st.audit.record(cid, &sess.username, sess.role.as_str(), "performance_profile_apply", pid.as_str(), "ok", "saved");
            ("200 OK", ps.to_json())
        }
        ("POST", "/api/v1/performance/profiles/rollback") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("administrator role required".into()))]));
            }
            let path = crate::performance::default_performance_path();
            let mut ps = crate::performance::PerformanceState::load_from(&path);
            let prev = match ps.rollback(&sess.username) {
                Ok(p) => p,
                Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            };
            if let Err(e) = ps.save_to(&path) {
                return ("500 Internal Server Error", obj(vec![("error", Value::String(e))]));
            }
            st.audit.record(cid, &sess.username, sess.role.as_str(), "performance_profile_rollback", prev.as_str(), "ok", "restored");
            ("200 OK", ps.to_json())
        }
        ("GET", "/api/v1/qos") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let q = crate::qos::QosState::load_from(&crate::qos::default_qos_path());
            ("200 OK", q.to_json())
        }
        ("POST", "/api/v1/qos") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = crate::qos::default_qos_path();
            let mut q = crate::qos::QosState::load_from(&p);
            let prof = crate::qos::QosProfile {
                id: b.get_str("id").unwrap_or("wan-qos").into(),
                interface: b.get_str("interface").unwrap_or("ens18").into(),
                qdisc: b.get_str("qdisc").unwrap_or("cake").into(),
                profile_kind: b.get_str("profile_kind").unwrap_or("corporate").into(),
                download_mbps: b.get_u64("download_mbps").unwrap_or(100) as u32,
                upload_mbps: b.get_u64("upload_mbps").unwrap_or(50) as u32,
                enabled: b.get_bool("enabled").unwrap_or(true),
            };
            match q.upsert(prof) {
                Ok(()) => {
                    let _ = q.save_to(&p);
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "qos_upsert", "qos", "ok", "qos profile saved");
                    ("200 OK", q.to_json())
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/monitoring/zabbix") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::monitoring::zabbix_template_json())
        }
        ("GET", "/api/v1/monitoring/prometheus") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let cs = crate::cluster::ClusterState::load_from(&crate::cluster::default_cluster_state_path());
            let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
            let txt = crate::telemetry::render_openmetrics(
                st.version,
                cs.quorum_ok,
                ti.blocked_ips.len() + ti.blocked_domains.len(),
            );
            ("200 OK", obj(vec![("format", Value::String("openmetrics".into())), ("metrics", Value::String(txt))]))
        }
        // ---- Phase 17.2: Connect, Telemetry, HyperLayer L1-L10, Reports (PDF), Command Center ----
        ("GET", "/api/v1/connectors") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::connect::list_json())
        }
        ("GET", "/api/v1/telemetry/status") | ("GET", "/api/v1/telemetry/snapshot") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::telemetry::snapshot_json(st.version, "fw-01"))
        }
        ("GET", "/api/v1/telemetry/catalog") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::telemetry::catalog_json())
        }
        ("GET", "/api/v1/telemetry/history") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let hist = crate::telemetry::load_history(std::path::Path::new(crate::telemetry::DEFAULT_HISTORY_PATH), 120);
            ("200 OK", obj(vec![("samples", Value::Array(hist))]))
        }
        ("GET", "/api/v1/security/layers/monitor") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", st.hyperlayer_monitor.to_json())
        }
        ("POST", "/api/v1/security/layers/monitor") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_ai() { return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))])); }
            let Ok(body) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let cfg = match crate::hyperlayer::MonitorConfig::from_json(&body) {
                Ok(c) => c, Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            };
            if !cfg.layers.is_empty() && (st.ai_config.provider != AiProvider::Gemini
                || st.ai_config.endpoint != AiProvider::Gemini.default_endpoint()
                || st.ai_config.model.is_empty() || st.ai_api_key().is_none()) {
                return ("400 Bad Request", obj(vec![("error", Value::String("Configure official Google Gemini first".into()))]));
            }
            if let Err(e) = cfg.save(&st.data_dir) { return ("500 Internal Server Error", obj(vec![("error", Value::String(e))])); }
            st.hyperlayer_monitor.update(cfg);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "hyperlayer_monitor_config", "L1-L10", "ok", "read-only Gemini monitoring selection updated");
            ("200 OK", st.hyperlayer_monitor.to_json())
        }
        ("GET", "/api/v1/security/layers") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let cs = crate::cluster::ClusterState::load_from(&crate::cluster::default_cluster_state_path());
            let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
            let pqc = crate::quantum::probe_capabilities();
            let tls_ok = st.data_dir.join("tls/server.crt").exists();
            let kernel=st.fw_socket.as_ref().and_then(|sock|crate::ipc::call_agent(sock,&obj(vec![("op",Value::String("status".into())),("correlation_id",Value::String(cid.into()))])).ok())
                .and_then(|r|r.get("data").and_then(|d|d.get_bool("table_loaded")));
            ("200 OK", crate::hyperlayer::status_with_kernel(!st.auth.needs_setup(), tls_ok, pqc.x25519_mlkem768 && pqc.ml_dsa_65 && pqc.ed25519, cs.quorum_ok, ti.blocked_ips.len() + ti.blocked_domains.len(),kernel))
        }
        ("GET", "/api/v1/diagnostics/jobs") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::command_center::status_json())
        }
        ("POST", "/api/v1/diagnostics/jobs") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let tool = b.get_str("tool").unwrap_or("");
            let target = b.get_str("target").unwrap_or("").trim();
            if tool == "ping" {
                ensure_ping_installed(cid);
                if let Some(ref sock) = st.fw_socket {
                    if let Ok(r) = crate::ipc::call_agent(sock, &obj(vec![
                        ("op", Value::String("diag_ping".into())),
                        ("target", Value::String(target.into())),
                        ("count", Value::Number(2.0)),
                        ("ipv6", Value::Bool(target.contains(':'))),
                        ("correlation_id", Value::String(cid.into())),
                    ])) {
                        if r.get_bool("ok") == Some(true) {
                            if let Some(data) = r.get("data").cloned() {
                                let out = data.get_str("output").unwrap_or("").to_string();
                                let ok = data.get_bool("ok").unwrap_or(false);
                                st.audit.record(cid, &sess.username, sess.role.as_str(), "diagnostic_job", tool, if ok { "ok" } else { "err" }, target);
                                return ("200 OK", obj(vec![
                                    ("tool", Value::String("ping".into())),
                                    ("target", Value::String(target.into())),
                                    ("ok", Value::Bool(ok)),
                                    ("stdout", Value::String(out)),
                                    ("stderr", Value::String(String::new())),
                                ]));
                            }
                        } else if let Some(err) = r.get_str("error") {
                            return ("400 Bad Request", obj(vec![("error", Value::String(err.into()))]));
                        }
                    }
                }
            }
            match crate::command_center::run_typed_diagnostic(tool, target) {
                Ok(res) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "diagnostic_job", tool, "ok", target);
                    ("200 OK", res)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/reports") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", obj(vec![("reports", Value::Array(crate::reports::list_reports()))]))
        }
        ("POST", "/api/v1/reports") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let rtype = b.get_str("type").unwrap_or("executive");
            let period = b.get_str("period").unwrap_or("7d");
            let locale = b.get_str("locale").unwrap_or("en-US");
            let lbls = crate::reports::labels_for_locale(locale);
            let cs = crate::cluster::ClusterState::load_from(&crate::cluster::default_cluster_state_path());
            let ti = crate::threat_intel::ThreatIntelState::load_from(&crate::threat_intel::default_threat_intel_path());
            let pqc = crate::quantum::probe_capabilities();
            let tls_ok = st.data_dir.join("tls/server.crt").exists();
            let hl = crate::hyperlayer::status_json(!st.auth.needs_setup(), tls_ok, pqc.x25519_mlkem768 && pqc.ml_dsa_65 && pqc.ed25519, cs.quorum_ok, ti.blocked_ips.len() + ti.blocked_domains.len());
            let snap = crate::telemetry::collect_now();
            let cpu_s = snap.cpu_usage_pct.map(|v| format!("{v:.1}%")).unwrap_or_else(|| lbls.unavailable.into());
            let load_s = snap.load_1m.map(|v| format!("{v:.2}")).unwrap_or_else(|| lbls.unavailable.into());
            let mem_s = snap.mem_used_bytes.map(|v| format!("{} MiB", v / (1024*1024))).unwrap_or_else(|| lbls.unavailable.into());
            let q_s = if cs.quorum_ok { lbls.ok_word } else { lbls.degraded_word };
            let ti_n = ti.blocked_ips.len() + ti.blocked_domains.len();
            let hl_s = hl.get_u64("deterministic_score").unwrap_or(0);
            let avi = crate::avi::findings_query(1, 1, None, None, None);
            let avi_u = avi.get_u64("unique_cves").unwrap_or(0);
            let avi_f = avi.get_u64("fix_available_cves").unwrap_or(0);
            let upd = crate::updater::Updater::default_system().status_json();
            let upd_st = upd.get_str("state").unwrap_or("IDLE");
            let mut summary = match locale {
                "pt-BR" | "pt-PT" => vec![
                    format!("Appliance: fw-01 | Versão: {} | Protocolo: AGP v{}", st.version, crate::agp::AGP_VERSION),
                    format!("Período: {} | CPU: {} | Load 1m: {}", period, cpu_s, load_s),
                    format!("Memória usada: {} | Tempo ativo: {}s", mem_s, snap.uptime_secs.unwrap_or(0)),
                    format!("Tráfego RX/TX acumulado: {} / {} bytes", snap.net_rx_bytes, snap.net_tx_bytes),
                    format!("Quórum de cluster: {} | Indicadores TI: {}", q_s, ti_n),
                    format!("Score determinístico HyperLayer (L1-L10): {}/100", hl_s),
                ],
                "es-ES" => vec![
                    format!("Appliance: fw-01 | Versión: {} | Protocolo: AGP v{}", st.version, crate::agp::AGP_VERSION),
                    format!("Período: {} | CPU: {} | Carga 1m: {}", period, cpu_s, load_s),
                    format!("Memoria usada: {} | Tiempo activo: {}s", mem_s, snap.uptime_secs.unwrap_or(0)),
                    format!("Tráfico RX/TX acumulado: {} / {} bytes", snap.net_rx_bytes, snap.net_tx_bytes),
                    format!("Quórum de clúster: {} | Indicadores TI: {}", q_s, ti_n),
                    format!("Puntuación determinista HyperLayer (L1-L10): {}/100", hl_s),
                ],
                "de-DE" => vec![
                    format!("Appliance: fw-01 | Version: {} | Protokoll: AGP v{}", st.version, crate::agp::AGP_VERSION),
                    format!("Zeitraum: {} | CPU: {} | Last 1m: {}", period, cpu_s, load_s),
                    format!("Belegter Speicher: {} | Laufzeit: {}s", mem_s, snap.uptime_secs.unwrap_or(0)),
                    format!("Kumulierter RX/TX-Verkehr: {} / {} Bytes", snap.net_rx_bytes, snap.net_tx_bytes),
                    format!("Cluster-Quorum: {} | TI-Indikatoren: {}", q_s, ti_n),
                    format!("Deterministischer HyperLayer-Wert (L1-L10): {}/100", hl_s),
                ],
                "fr-FR" => vec![
                    format!("Appliance : fw-01 | Version : {} | Protocole : AGP v{}", st.version, crate::agp::AGP_VERSION),
                    format!("Période : {} | CPU : {} | Charge 1m : {}", period, cpu_s, load_s),
                    format!("Mémoire utilisée : {} | Disponibilité : {}s", mem_s, snap.uptime_secs.unwrap_or(0)),
                    format!("Trafic RX/TX cumulé : {} / {} octets", snap.net_rx_bytes, snap.net_tx_bytes),
                    format!("Quorum du cluster : {} | Indicateurs TI : {}", q_s, ti_n),
                    format!("Score déterministe HyperLayer (L1-L10) : {}/100", hl_s),
                ],
                _ => vec![
                    format!("Appliance: fw-01 | Version: {} | Protocol: AGP v{}", st.version, crate::agp::AGP_VERSION),
                    format!("Period: {} | CPU: {} | Load 1m: {}", period, cpu_s, load_s),
                    format!("Memory used: {} | Uptime: {}s", mem_s, snap.uptime_secs.unwrap_or(0)),
                    format!("Cumulative RX/TX traffic: {} / {} bytes", snap.net_rx_bytes, snap.net_tx_bytes),
                    format!("Cluster quorum: {} | TI indicators: {}", q_s, ti_n),
                    format!("HyperLayer deterministic score (L1-L10): {}/100", hl_s),
                ],
            };
            summary.push(format!("Report: {rtype} | AVI active CVEs: {avi_u} (fixable: {avi_f}) | AGP state: {upd_st}"));
            let bars: Vec<(String, f64)> = hl.get("layers").and_then(|v| v.as_array()).map(|arr| {
                arr.iter().map(|l| (
                    format!("{} {}", l.get_str("id").unwrap_or(""), l.get_str("name").unwrap_or("")),
                    l.get_u64("coverage_score").unwrap_or(0) as f64,
                )).collect()
            }).unwrap_or_default();
            let format_str = b.get_str("format").unwrap_or("pdf");
            let rfmt = crate::reports::ReportFormat::parse(format_str);
            match crate::reports::generate_and_store_formatted(locale, rtype, rfmt, period, &summary, &bars) {
                Ok(meta) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "report_generate", rtype, "ok", period);
                    ("201 Created", meta)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/migration/analyze") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            ("200 OK", crate::monitoring::analyze_migration_source(b.get_str("format").unwrap_or(""), b.get_str("content").unwrap_or("")))
        }

        ("GET", "/api/v1/interfaces") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            let backend = crate::network::detect_network_backend();
            let discovered = discover_interfaces();
            let assigned_roles = crate::services::dhcp_interfaces();
            let mut merged = Vec::new();
            for d in discovered {
                let mut m = d.to_json().as_object().cloned().unwrap_or_default();
                if let Some(cfg) = st.interface_configs.iter().find(|c| c.name == d.name) {
                    let kernel_up = d.operstate.eq_ignore_ascii_case("up");
                    let state = if cfg.reconciliation_state == "failed" {
                        "failed"
                    } else if cfg.enabled != kernel_up
                        || (cfg.ipv4_mode == "static" && !cfg.ipv4_addresses.is_empty() && !cfg.ipv4_addresses.iter().all(|a| d.ipv4.contains(a)))
                        || cfg.mtu != d.mtu
                    {
                        "externally_modified"
                    } else {
                        "applied"
                    };
                    let mut cfg_copy = cfg.clone();
                    cfg_copy.reconciliation_state = state.into();
                    m.insert("config".into(), cfg_copy.to_json());
                    m.insert("role".into(), Value::String(cfg.role.clone()));
                    m.insert("display_name".into(), Value::String(cfg.display_name.clone()));
                    m.insert("description".into(), Value::String(cfg.description.clone()));
                    m.insert("reconciliation_state".into(), Value::String(state.into()));
                } else {
                    let imported_role = if d.name == "lo" { "LOOPBACK" } else { assigned_roles.iter().find(|v| v.get_str("name") == Some(d.name.as_str())).and_then(|v| v.get_str("role")).unwrap_or("OTHER") };
                    m.insert("role".into(), Value::String(imported_role.into()));
                    m.insert("display_name".into(), Value::String(d.name.clone()));
                    m.insert("description".into(), Value::String("Imported from Linux kernel".into()));
                    m.insert("reconciliation_state".into(), Value::String("imported".into()));
                }
                merged.push(Value::Object(m));
            }
            let rb_avail = std::path::Path::new("/var/lib/aegis/network_rollback/last.json").exists();
            ("200 OK", obj(vec![
                ("backend", Value::String(backend.into())),
                ("interfaces", Value::Array(merged)),
                ("rollback_available", Value::Bool(rb_avail)),
            ]))
        }
        ("POST", "/api/v1/interfaces/config") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let Ok(mut cfg) = crate::network::InterfaceConfig::from_json(&b) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid interface configuration".into()))]));
            };
            if cfg.name == "lo" {
                return ("400 Bad Request", obj(vec![("error", Value::String("loopback interface cannot be modified".into()))]));
            }
            if let Err(e) = cfg.validate(&st.interface_configs) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            let apply_now = b.get_bool("apply").unwrap_or(true);
            if apply_now {
                let Some(ref sock) = st.fw_socket else {
                    return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
                };
                let payload = obj(vec![
                    ("op", Value::String("network_iface_apply".into())),
                    ("correlation_id", Value::String(cid.into())),
                    ("config", cfg.to_json()),
                    ("routes", Value::Array(st.routes.iter().map(|r| r.to_json()).collect())),
                ]);
                match crate::ipc::call_agent(sock, &payload) {
                    Ok(res) => {
                        cfg.reconciliation_state = "applied".into();
                        cfg.last_error.clear();
                        st.interface_configs.retain(|c| c.name != cfg.name);
                        st.interface_configs.push(cfg.clone());
                        st.persist_config();
                        st.audit.record(cid, &sess.username, sess.role.as_str(), "network_iface_apply", &cfg.name, "ok", &cfg.role);
                        ("200 OK", obj(vec![("ok", Value::Bool(true)), ("result", res), ("config", cfg.to_json())]))
                    }
                    Err(e) => {
                        cfg.reconciliation_state = "failed".into();
                        cfg.last_error = e.clone();
                        st.audit.record(cid, &sess.username, sess.role.as_str(), "network_iface_apply", &cfg.name, "err", &e);
                        ("400 Bad Request", obj(vec![("error", Value::String(e))]))
                    }
                }
            } else {
                cfg.reconciliation_state = "pending".into();
                st.interface_configs.retain(|c| c.name != cfg.name);
                st.interface_configs.push(cfg.clone());
                st.persist_config();
                st.audit.record(cid, &sess.username, sess.role.as_str(), "network_iface_stage", &cfg.name, "ok", "pending");
                ("200 OK", obj(vec![("ok", Value::Bool(true)), ("config", cfg.to_json())]))
            }
        }
        ("POST", "/api/v1/interfaces/toggle") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let name = b.get_str("name").unwrap_or("").trim().to_string();
            let enabled = b.get_bool("enabled").unwrap_or(true);
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            let mut cfg = st.interface_configs.iter().find(|c| c.name == name).cloned().unwrap_or_else(|| {
                let disc = discover_interfaces().into_iter().find(|d| d.name == name);
                crate::network::InterfaceConfig {
                    name: name.clone(),
                    display_name: name.clone(),
                    description: String::new(),
                    enabled,
                    role: "OTHER".into(),
                    ipv4_mode: if disc.as_ref().map(|d| !d.ipv4.is_empty()).unwrap_or(false) { "static".into() } else { "disabled".into() },
                    ipv4_addresses: disc.as_ref().map(|d| d.ipv4.clone()).unwrap_or_default(),
                    ipv4_gateway: String::new(),
                    ipv4_dns: Vec::new(),
                    ipv4_metric: 100,
                    accept_dhcp_routes: true,
                    accept_dhcp_dns: true,
                    ipv6_mode: "disabled".into(),
                    ipv6_addresses: Vec::new(),
                    ipv6_gateway: String::new(),
                    ipv6_dns: Vec::new(),
                    ipv6_metric: 100,
                    mtu: disc.map(|d| d.mtu).unwrap_or(1500),
                    reconciliation_state: "pending".into(),
                    last_error: String::new(),
                }
            });
            cfg.enabled = enabled;
            let payload = obj(vec![
                ("op", Value::String("network_iface_apply".into())),
                ("correlation_id", Value::String(cid.into())),
                ("config", cfg.to_json()),
                ("routes", Value::Array(st.routes.iter().map(|r| r.to_json()).collect())),
            ]);
            match crate::ipc::call_agent(sock, &payload) {
                Ok(res) => {
                    cfg.reconciliation_state = "applied".into();
                    st.interface_configs.retain(|c| c.name != name);
                    st.interface_configs.push(cfg);
                    st.persist_config();
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "network_iface_toggle", &name, "ok", if enabled { "up" } else { "down" });
                    ("200 OK", res)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/interfaces/rollback") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            let payload = obj(vec![
                ("op", Value::String("network_rollback".into())),
                ("correlation_id", Value::String(cid.into())),
            ]);
            match crate::ipc::call_agent(sock, &payload) {
                Ok(res) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "network_rollback", "interfaces", "ok", "rolled back");
                    ("200 OK", res)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/network/transactions/status") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let Some(ref sock) = st.fw_socket else {
                return ("200 OK", obj(vec![("status", Value::String("idle".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("network_tx_status".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => ("200 OK", r),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/network/transactions/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let cfg_val = b.get("config").unwrap_or(&b);
            let Ok(mut cfg) = crate::network::InterfaceConfig::from_json(cfg_val) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid interface configuration".into()))]));
            };
            if let Err(e) = cfg.validate(&st.interface_configs) { return ("400 Bad Request", obj(vec![("error", Value::String(e))])); }
            let timeout_secs = b.get_u64("confirm_timeout_secs").unwrap_or(90).clamp(15, 300);
            let Some(ref sock) = st.fw_socket else { return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))])); };
            let payload = obj(vec![
                ("op", Value::String("network_tx_apply".into())),
                ("correlation_id", Value::String(cid.into())),
                ("config", cfg.to_json()),
                ("confirm_timeout_secs", Value::Number(timeout_secs as f64)),
            ]);
            match crate::ipc::call_agent(sock, &payload) {
                Ok(r) => {
                    cfg.reconciliation_state = "pending".into();
                    st.interface_configs.retain(|c| c.name != cfg.name);
                    st.interface_configs.push(cfg);
                    st.persist_config();
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "network_tx_apply", "network", "ok", "awaiting_confirm");
                    ("200 OK", r)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/network/transactions/confirm") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Some(ref sock) = st.fw_socket else { return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))])); };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("network_tx_confirm".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => {
                    for c in &mut st.interface_configs {
                        if c.reconciliation_state == "pending" { c.reconciliation_state = "applied".into(); }
                    }
                    st.persist_config();
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "network_tx_confirm", "network", "ok", "confirmed");
                    ("200 OK", r)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/vlans") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", obj(vec![("vlans", Value::Array(st.vlans.iter().map(|v| v.to_json()).collect()))]))
        }
        ("POST", "/api/v1/vlans") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let vlan = match crate::network::VlanConfig::from_json(&b) { Ok(v) => v, Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])) };
            if let Err(e) = vlan.validate(&st.vlans) { return ("400 Bad Request", obj(vec![("error", Value::String(e))])); }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            if let Err(e) = crate::ipc::call_agent(sock, &obj(vec![
                    ("op", Value::String("network_apply".into())), ("kind", Value::String("vlan".into())),
                    ("action", Value::String("apply".into())), ("parent_if", Value::String(vlan.parent_if.clone())),
                    ("vlan_id", Value::Number(vlan.vlan_id as f64)), ("name", Value::String(vlan.name.clone())),
                    ("address_cidr", Value::String(vlan.ipv4_cidr.clone())), ("mtu", Value::Number(vlan.mtu as f64)),
                    ("correlation_id", Value::String(cid.into())),
                ])) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            st.vlans.retain(|v| v.name != vlan.name);
            st.vlans.push(vlan.clone());
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "upsert_vlan", &vlan.name, "ok", &vlan.ipv4_cidr);
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("vlan", vlan.to_json())]))
        }
        ("POST", "/api/v1/vlans/delete") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let name = b.get_str("name").unwrap_or("").trim().to_string();
            if let Some(existing) = st.vlans.iter().find(|v| v.name == name).cloned() {
                let Some(ref sock) = st.fw_socket else {
                    return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
                };
                if let Err(e) = crate::ipc::call_agent(sock, &obj(vec![
                        ("op", Value::String("network_apply".into())), ("kind", Value::String("vlan".into())),
                        ("action", Value::String("delete".into())), ("parent_if", Value::String(existing.parent_if)),
                        ("vlan_id", Value::Number(existing.vlan_id as f64)), ("name", Value::String(existing.name)),
                        ("correlation_id", Value::String(cid.into())),
                    ])) {
                    return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
                }
            }
            st.vlans.retain(|v| v.name != name);
            st.persist_config();
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }
        ("GET", "/api/v1/bridges") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", obj(vec![("bridges", Value::Array(st.bridges.iter().map(|b| b.to_json()).collect()))]))
        }
        ("POST", "/api/v1/bridges") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let br = match crate::network::BridgeConfig::from_json(&b) { Ok(x) => x, Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])) };
            if let Some(ref sock) = st.fw_socket {
                let _ = crate::ipc::call_agent(sock, &obj(vec![
                    ("op", Value::String("network_apply".into())), ("kind", Value::String("bridge".into())),
                    ("action", Value::String("apply".into())), ("name", Value::String(br.name.clone())),
                    ("address_cidr", Value::String(br.ipv4_cidr.clone())), ("mtu", Value::Number(br.mtu as f64)),
                    ("correlation_id", Value::String(cid.into())),
                ]));
            }
            st.bridges.retain(|x| x.name != br.name);
            st.bridges.push(br.clone());
            st.persist_config();
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("bridge", br.to_json())]))
        }
        ("POST", "/api/v1/bridges/delete") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let name = b.get_str("name").unwrap_or("").trim().to_string();
            if let Some(ref sock) = st.fw_socket {
                let _ = crate::ipc::call_agent(sock, &obj(vec![
                    ("op", Value::String("network_apply".into())), ("kind", Value::String("bridge".into())),
                    ("action", Value::String("delete".into())), ("name", Value::String(name.clone())),
                    ("correlation_id", Value::String(cid.into())),
                ]));
            }
            st.bridges.retain(|x| x.name != name);
            st.persist_config();
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }
        ("GET", "/api/v1/bonds") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", obj(vec![("bonds", Value::Array(st.bonds.iter().map(|b| b.to_json()).collect()))]))
        }
        ("POST", "/api/v1/bonds") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let bd = match crate::network::BondConfig::from_json(&b) { Ok(x) => x, Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])) };
            if let Some(ref sock) = st.fw_socket {
                let _ = crate::ipc::call_agent(sock, &obj(vec![
                    ("op", Value::String("network_apply".into())), ("kind", Value::String("bond".into())),
                    ("action", Value::String("apply".into())), ("name", Value::String(bd.name.clone())),
                    ("mode", Value::String(bd.mode.clone())), ("address_cidr", Value::String(bd.ipv4_cidr.clone())),
                    ("mtu", Value::Number(bd.mtu as f64)), ("correlation_id", Value::String(cid.into())),
                ]));
            }
            st.bonds.retain(|x| x.name != bd.name);
            st.bonds.push(bd.clone());
            st.persist_config();
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("bond", bd.to_json())]))
        }
        ("POST", "/api/v1/bonds/delete") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let name = b.get_str("name").unwrap_or("").trim().to_string();
            if let Some(ref sock) = st.fw_socket {
                let _ = crate::ipc::call_agent(sock, &obj(vec![
                    ("op", Value::String("network_apply".into())), ("kind", Value::String("bond".into())),
                    ("action", Value::String("delete".into())), ("name", Value::String(name.clone())),
                    ("correlation_id", Value::String(cid.into())),
                ]));
            }
            st.bonds.retain(|x| x.name != name);
            st.persist_config();
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }
        ("GET", "/api/v1/vips") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", obj(vec![("vips", Value::Array(st.vips.iter().map(|v| v.to_json()).collect()))]))
        }
        ("POST", "/api/v1/vips") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let vip = match crate::network::VirtualIpConfig::from_json(&b) { Ok(x) => x, Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])) };
            if let Some(ref sock) = st.fw_socket {
                if let Err(e) = crate::ipc::call_agent(sock, &obj(vec![
                    ("op", Value::String("network_vip_apply".into())), ("action", Value::String("upsert".into())),
                    ("vip", vip.to_json()), ("correlation_id", Value::String(cid.into())),
                ])) {
                    return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
                }
            }
            st.vips.retain(|x| x.id != vip.id);
            st.vips.push(vip.clone());
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "upsert_vip", &vip.id, "ok", &vip.cidr);
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("vip", vip.to_json())]))
        }
        ("POST", "/api/v1/vips/delete") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let id = b.get_str("id").unwrap_or("").trim().to_string();
            if let Some(existing) = st.vips.iter().find(|x| x.id == id).cloned() {
                if let Some(ref sock) = st.fw_socket {
                    let _ = crate::ipc::call_agent(sock, &obj(vec![
                        ("op", Value::String("network_vip_apply".into())), ("action", Value::String("delete".into())),
                        ("vip", existing.to_json()), ("correlation_id", Value::String(cid.into())),
                    ]));
                }
            }
            st.vips.retain(|x| x.id != id);
            st.persist_config();
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }
        ("GET", "/api/v1/pbr") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", obj(vec![("rules", Value::Array(st.pbr_rules.iter().map(|p| p.to_json()).collect()))]))
        }
        ("POST", "/api/v1/pbr") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let rule = match crate::network::PbrRuleConfig::from_json(&b) { Ok(x) => x, Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])) };
            if let Some(ref sock) = st.fw_socket {
                if let Err(e) = crate::ipc::call_agent(sock, &obj(vec![
                    ("op", Value::String("network_pbr_apply".into())), ("action", Value::String("upsert".into())),
                    ("rule", rule.to_json()), ("correlation_id", Value::String(cid.into())),
                ])) {
                    return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
                }
            }
            st.pbr_rules.retain(|x| x.id != rule.id);
            st.pbr_rules.push(rule.clone());
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "upsert_pbr", &rule.id, "ok", "applied");
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("rule", rule.to_json())]))
        }
        ("POST", "/api/v1/pbr/delete") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let id = b.get_str("id").unwrap_or("").trim().to_string();
            if let Some(existing) = st.pbr_rules.iter().find(|x| x.id == id).cloned() {
                if let Some(ref sock) = st.fw_socket {
                    let _ = crate::ipc::call_agent(sock, &obj(vec![
                        ("op", Value::String("network_pbr_apply".into())), ("action", Value::String("delete".into())),
                        ("rule", existing.to_json()), ("correlation_id", Value::String(cid.into())),
                    ]));
                }
            }
            st.pbr_rules.retain(|x| x.id != id);
            st.persist_config();
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }
        ("GET", "/api/v1/gateway-groups") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", obj(vec![("groups", Value::Array(st.gateway_groups.iter().map(|g| g.to_json()).collect()))]))
        }
        ("POST", "/api/v1/gateway-groups") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let grp = match crate::network::GatewayGroup::from_json(&b) { Ok(x) => x, Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])) };
            st.gateway_groups.retain(|x| x.id != grp.id);
            st.gateway_groups.push(grp.clone());
            st.persist_config();
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("group", grp.to_json())]))
        }
        ("POST", "/api/v1/gateway-groups/delete") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let id = b.get_str("id").unwrap_or("").trim().to_string();
            st.gateway_groups.retain(|x| x.id != id);
            st.persist_config();
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }
        ("GET", "/api/v1/routing/dynamic") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", obj(vec![
                ("config", st.dynamic_routing.to_json()),
                ("rendered", Value::String(st.dynamic_routing.render_frr_conf())),
            ]))
        }
        ("POST", "/api/v1/routing/dynamic") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let cfg = match crate::network::DynamicRoutingConfig::from_json(&b) { Ok(x) => x, Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])) };
            if let Some(ref sock) = st.fw_socket {
                if let Err(e) = crate::ipc::call_agent(sock, &obj(vec![
                    ("op", Value::String("network_frr_apply".into())),
                    ("config", cfg.to_json()),
                    ("correlation_id", Value::String(cid.into())),
                ])) {
                    return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
                }
            }
            st.dynamic_routing = cfg.clone();
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "dynamic_routing", "frr", "ok", if cfg.enabled { "enabled" } else { "disabled" });
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("config", cfg.to_json()), ("rendered", Value::String(cfg.render_frr_conf()))]))
        }
        ("POST", "/api/v1/interfaces/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            let mut m = b.as_object().cloned().unwrap_or_default();
            m.insert("op".into(), Value::String("network_apply".into()));
            m.insert("correlation_id".into(), Value::String(cid.into()));
            match crate::ipc::call_agent(sock, &Value::Object(m)) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "network_apply", b.get_str("parent_if").unwrap_or("vlan"), "ok", b.get_str("action").unwrap_or("apply"));
                    ("200 OK", r)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("GET", "/api/v1/zones") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            let list = st.zones.iter().map(|z| z.to_json()).collect();
            ("200 OK", obj(vec![("zones", Value::Array(list))]))
        }

        ("POST", "/api/v1/zones") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let z = ZoneConfig {
                name: b.get_str("name").unwrap_or("").into(),
                interfaces: b
                    .get("interfaces")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                    .unwrap_or_default(),
                description: b.get_str("description").unwrap_or("").into(),
                allow_admin_access: b.get_bool("allow_admin_access").unwrap_or(false),
            };
            if let Err(e) = z.validate() {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            st.zones.retain(|old| old.name != z.name);
            let zname = z.name.clone();
            st.zones.push(z);
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "upsert_zone", &zname, "ok", "zone updated");
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }

        ("GET", "/api/v1/gateways") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            ("200 OK", obj(vec![
                ("gateways", Value::Array(st.gateways.iter().map(|g| g.to_json()).collect())),
            ]))
        }
        ("POST", "/api/v1/gateways") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let mut gw = match crate::network::GatewayConfig::from_json(&b) {
                Ok(g) => g,
                Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            };
            if gw.is_default {
                for other in &mut st.gateways {
                    if other.family == gw.family && other.id != gw.id {
                        other.is_default = false;
                    }
                }
            }
            crate::network::probe_gateway(&mut gw);
            if gw.is_default && gw.enabled {
                if let Some(ref sock) = st.fw_socket {
                    let def_dst = if gw.family == "ipv6" { "::/0" } else { "0.0.0.0/0" };
                    let r_payload = obj(vec![
                        ("op", Value::String("network_route_apply".into())),
                        ("correlation_id", Value::String(cid.into())),
                        ("action", Value::String("upsert".into())),
                        ("route", obj(vec![
                            ("destination", Value::String(def_dst.into())),
                            ("gateway", Value::String(gw.gateway_ip.clone())),
                            ("interface", Value::String(gw.interface.clone())),
                            ("family", Value::String(gw.family.clone())),
                            ("metric", Value::Number(gw.metric as f64)),
                            ("enabled", Value::Bool(true)),
                        ])),
                    ]);
                    let _ = crate::ipc::call_agent(sock, &r_payload);
                }
            }
            let gid = gw.id.clone();
            st.gateways.retain(|g| g.id != gid);
            st.gateways.push(gw.clone());
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "upsert_gateway", &gid, "ok", &gw.gateway_ip);
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("gateway", gw.to_json())]))
        }
        ("POST", "/api/v1/gateways/delete") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let gid = b.get_str("id").unwrap_or("").trim().to_string();
            st.gateways.retain(|g| g.id != gid);
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "delete_gateway", &gid, "ok", "deleted");
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }
        ("POST", "/api/v1/gateways/probe") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let b = parse_body_json(req).unwrap_or_else(|_| obj(vec![]));
            let target_id = b.get_str("id").unwrap_or("").trim().to_string();
            for gw in &mut st.gateways {
                if target_id.is_empty() || gw.id == target_id {
                    crate::network::probe_gateway(gw);
                }
            }
            st.persist_config();
            ("200 OK", obj(vec![
                ("gateways", Value::Array(st.gateways.iter().map(|g| g.to_json()).collect())),
            ]))
        }

        ("GET", "/api/v1/routes") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            ("200 OK", obj(vec![
                ("backend", Value::String(crate::network::detect_network_backend().into())),
                ("routes", Value::Array(st.routes.iter().map(|r| r.to_json()).collect())),
                ("kernel_routes", Value::Array(crate::network::discover_kernel_routes())),
            ]))
        }

        ("POST", "/api/v1/routes") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let route = match StaticRoute::from_json(&b) {
                Ok(r) => r,
                Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            };
            if let Some(ref sock) = st.fw_socket {
                let payload = obj(vec![
                    ("op", Value::String("network_route_apply".into())),
                    ("correlation_id", Value::String(cid.into())),
                    ("action", Value::String("upsert".into())),
                    ("route", route.to_json()),
                ]);
                if let Err(e) = crate::ipc::call_agent(sock, &payload) {
                    return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
                }
            }
            let rid = route.id.clone();
            st.routes.retain(|r| r.id != rid);
            st.routes.push(route.clone());
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "upsert_route", &rid, "ok", &route.destination);
            ("201 Created", obj(vec![("ok", Value::Bool(true)), ("route", route.to_json())]))
        }

        ("POST", "/api/v1/routes/delete") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let rid = b.get_str("id").unwrap_or("").trim().to_string();
            if let Some(existing) = st.routes.iter().find(|r| r.id == rid).cloned() {
                if let Some(ref sock) = st.fw_socket {
                    let payload = obj(vec![
                        ("op", Value::String("network_route_apply".into())),
                        ("correlation_id", Value::String(cid.into())),
                        ("action", Value::String("delete".into())),
                        ("route", existing.to_json()),
                    ]);
                    let _ = crate::ipc::call_agent(sock, &payload);
                }
            }
            st.routes.retain(|r| r.id != rid);
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "delete_route", &rid, "ok", "deleted");
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }

        ("GET", "/api/v1/firewall") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            let _ = st.fw_engine.rollback_if_expired();
            let pending = st.fw_engine.pending_status();
            (
                "200 OK",
                obj(vec![
                    ("policy", st.policy.to_json()),
                    ("pending", pending.unwrap_or(Value::Null)),
                    ("apply_enabled", Value::Bool(st.apply_enabled)),
                    ("table_name", Value::String(st.fw_engine.table_name.clone())),
                ]),
            )
        }

        ("POST", "/api/v1/firewall/rules") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let rule = match PolicyRule::from_json(&b) {
                Ok(r) => r,
                Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            };
            let rid = rule.id.clone();
            st.policy.rules.retain(|r| r.id != rid);
            st.policy.rules.push(rule);
            st.policy.version += 1;
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "upsert_fw_rule", &rid, "ok", "firewall rule staged");
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("rule_id", Value::String(rid))]))
        }

        ("POST", "/api/v1/firewall/rules/delete") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let id = b.get_str("id").unwrap_or("");
            st.policy.rules.retain(|r| r.id != id);
            st.policy.version += 1;
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "delete_fw_rule", id, "ok", "firewall rule removed");
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }

        ("POST", "/api/v1/firewall/preview") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            match st.fw_engine.preview(&st.policy) {
                Ok((rendered, diff)) => (
                    "200 OK",
                    obj(vec![
                        ("rendered", Value::String(rendered)),
                        ("diff", Value::String(diff)),
                    ]),
                ),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("GET", "/api/v1/system/certificates") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            ("200 OK", st.tls.status_json())
        }

        ("POST", "/api/v1/system/certificates/regenerate") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let cn = parse_body_json(req)
                .ok()
                .and_then(|b| b.get_str("common_name").map(str::to_string))
                .unwrap_or_else(|| "aegis.local".into());
            match st.tls.regenerate_self_signed(&cn) {
                Ok(_) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "tls_regenerate", "tls", "ok", &cn);
                    ("200 OK", st.tls.status_json())
                }
                Err(e) => classify_pkg_err(&e),
            }
        }

        ("POST", "/api/v1/system/certificates/import") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let cert_pem = b.get_str("certificate_pem").unwrap_or("");
            let key_pem = b.get_str("private_key_pem").unwrap_or("");
            match st.tls.import_custom_pem(cert_pem, key_pem) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "tls_import", "tls", "ok", "custom certificate imported");
                    ("200 OK", st.tls.status_json())
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("GET", "/api/v1/objects") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            let items: Vec<Value> = st
                .address_groups
                .iter()
                .map(|(n, mems)| {
                    obj(vec![
                        ("name", Value::String(n.clone())),
                        ("members", Value::Array(mems.iter().map(|m| Value::String(m.clone())).collect())),
                    ])
                })
                .collect();
            ("200 OK", obj(vec![("groups", Value::Array(items))]))
        }

        ("POST", "/api/v1/objects") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let name = b.get_str("name").unwrap_or("").trim();
            if name.is_empty() || name.len() > 32 || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid group name".into()))]));
            }
            let members: Vec<String> = b
                .get("members")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            for m in &members {
                if crate::policy::parse_cidr_or_ip(m).is_err() {
                    return ("400 Bad Request", obj(vec![("error", Value::String(format!("invalid member CIDR/IP: {m}")))]));
                }
            }
            st.address_groups.retain(|(n, _)| n != name);
            st.address_groups.push((name.to_string(), members));
            st.audit.record(cid, &sess.username, sess.role.as_str(), "upsert_object_group", name, "ok", "address group updated");
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }

        ("GET", "/api/v1/firewall/counters") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            if let Some(ref sock) = st.fw_socket {
                match ipc::call_agent(sock, &obj(vec![("op", Value::String("list_counters".into()))])) {
                    Ok(resp) => return ("200 OK", resp),
                    Err(e) => return ("502 Bad Gateway", obj(vec![("error", Value::String(e))])),
                }
            }
            ("200 OK", obj(vec![("total_packets", Value::Number(0.0)), ("total_bytes", Value::Number(0.0)), ("rules", Value::Array(Vec::new()))]))
        }

        ("POST", "/api/v1/firewall/apply") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let confirm_secs = parse_body_json(req)
                .ok()
                .and_then(|b| b.get_u64("confirm_secs"))
                .unwrap_or(DEFAULT_CONFIRM_SECS)
                .clamp(5, 180);
            if let Some(ref sock) = st.fw_socket {
                let ipc_req = obj(vec![
                    ("op", Value::String("apply_policy".into())),
                    ("correlation_id", Value::String(cid.into())),
                    ("confirm_secs", Value::Number(confirm_secs as f64)),
                    ("policy", st.policy.to_json()),
                ]);
                return match ipc::call_agent(sock, &ipc_req) {
                    Ok(resp) => {
                        st.audit.record(cid, &sess.username, sess.role.as_str(), "apply_firewall_ipc", &st.fw_engine.table_name, "pending_confirm", "applied via fw-agent socket");
                        ("200 OK", resp.get("data").cloned().unwrap_or(resp))
                    }
                    Err(e) => {
                        st.audit.record(cid, &sess.username, sess.role.as_str(), "apply_firewall_ipc", &st.fw_engine.table_name, "error", &e);
                        ("400 Bad Request", obj(vec![("error", Value::String(e))]))
                    }
                };
            }
            if !st.apply_enabled {
                return (
                    "409 Conflict",
                    obj(vec![(
                        "error",
                        Value::String("kernel nftables apply disabled (configure AEGIS_FW_SOCKET or AEGIS_ENABLE_NFT_APPLY=1 inside an isolated lab)".into()),
                    )]),
                );
            }
            match st.fw_engine.apply_with_rollback(&st.policy, confirm_secs) {
                Ok(pending) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "apply_firewall", &st.fw_engine.table_name, "pending_confirm", "applied with timed rollback");
                    (
                        "200 OK",
                        obj(vec![
                            ("ok", Value::Bool(true)),
                            ("confirm_token", Value::String(pending.token)),
                            ("deadline_epoch", Value::Number(pending.deadline_epoch as f64)),
                            ("confirm_secs", Value::Number(confirm_secs as f64)),
                        ]),
                    )
                }
                Err(e) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "apply_firewall", &st.fw_engine.table_name, "error", &e);
                    ("400 Bad Request", obj(vec![("error", Value::String(e))]))
                }
            }
        }

        ("POST", "/api/v1/firewall/confirm") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let tok = b.get_str("confirm_token").unwrap_or("");
            if let Some(ref sock) = st.fw_socket {
                let ipc_req = obj(vec![
                    ("op", Value::String("confirm_commit".into())),
                    ("correlation_id", Value::String(cid.into())),
                    ("confirm_token", Value::String(tok.into())),
                ]);
                return match ipc::call_agent(sock, &ipc_req) {
                    Ok(_) => {
                        st.audit.record(cid, &sess.username, sess.role.as_str(), "confirm_firewall_ipc", &st.fw_engine.table_name, "ok", "confirmed via IPC");
                        ("200 OK", obj(vec![("ok", Value::Bool(true))]))
                    }
                    Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
                };
            }
            match st.fw_engine.confirm(tok) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "confirm_firewall", &st.fw_engine.table_name, "ok", "commit confirmed");
                    ("200 OK", obj(vec![("ok", Value::Bool(true))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("POST", "/api/v1/firewall/rollback") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            if let Some(ref sock) = st.fw_socket {
                let ipc_req = obj(vec![
                    ("op", Value::String("rollback_now".into())),
                    ("correlation_id", Value::String(cid.into())),
                ]);
                return match ipc::call_agent(sock, &ipc_req) {
                    Ok(_) => {
                        st.audit.record(cid, &sess.username, sess.role.as_str(), "rollback_firewall_ipc", &st.fw_engine.table_name, "ok", "rolled back via IPC");
                        ("200 OK", obj(vec![("ok", Value::Bool(true))]))
                    }
                    Err(e) => classify_pkg_err(&e),
                };
            }
            if !st.apply_enabled {
                return ("409 Conflict", obj(vec![("error", Value::String("kernel apply disabled".into()))]));
            }
            match st.fw_engine.rollback_now() {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "rollback_firewall", &st.fw_engine.table_name, "ok", "rolled back to known-good");
                    ("200 OK", obj(vec![("ok", Value::Bool(true))]))
                }
                Err(e) => classify_pkg_err(&e),
            }
        }

        ("GET", "/api/v1/nat") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            ("200 OK", obj(vec![("nat_rules", Value::Array(st.policy.nat_rules.iter().map(|n| n.to_json()).collect()))]))
        }

        ("POST", "/api/v1/nat") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let nat = match NatRule::from_json(&b) {
                Ok(n) => n,
                Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            };
            let nid = nat.id.clone();
            st.policy.nat_rules.retain(|x| x.id != nid);
            st.policy.nat_rules.push(nat);
            st.policy.version += 1;
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "upsert_nat", &nid, "ok", "NAT rule staged");
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }
        ("POST", "/api/v1/nat/delete") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let id = b.get_str("id").unwrap_or("");
            let before = st.policy.nat_rules.len();
            st.policy.nat_rules.retain(|x| x.id != id);
            if st.policy.nat_rules.len() == before {
                return ("404 Not Found", obj(vec![("error", Value::String("NAT rule not found".into()))]));
            }
            st.policy.version += 1;
            st.persist_config();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "delete_nat", id, "ok", "NAT rule deleted");
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }

        ("GET", "/api/v1/dhcp") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            ("200 OK", obj(vec![("pools", Value::Array(st.dhcp_pools.iter().map(|p| p.to_json()).collect()))]))
        }

        ("POST", "/api/v1/dhcp") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let pool = DhcpPool {
                interface: b.get_str("interface").unwrap_or("").into(),
                range_start: b.get_str("range_start").unwrap_or("").into(),
                range_end: b.get_str("range_end").unwrap_or("").into(),
                lease_time: b.get_str("lease_time").unwrap_or("12h").into(),
                gateway: b.get_str("gateway").unwrap_or("").into(),
                dns_server: b.get_str("dns_server").unwrap_or("").into(),
                reservations: Vec::new(),
            };
            if let Err(e) = pool.validate() {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            st.dhcp_pools.retain(|p| p.interface != pool.interface);
            st.dhcp_pools.push(pool);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "upsert_dhcp", "dhcp", "ok", "DHCP pool configured");
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }

        ("GET", "/api/v1/dns") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            let rules = st.dns_intel.policies.iter().map(|r| r.to_json()).collect();
            let feeds = st.dns_intel.feeds.iter().map(|f| f.to_json()).collect();
            let live_proxy = fs::read_to_string(&st.dns_stats_file)
                .ok()
                .and_then(|s| json::parse(&s).ok())
                .unwrap_or(Value::Null);
            let live_shield = crate::dns_shield::live_stats();
            let shield_cfg = crate::dns_shield::load_config();
            let runtime = crate::asce::collect_dns_path();
            let unbound = crate::services::load_unbound();
            (
                "200 OK",
                obj(vec![
                    ("stats", live_shield),
                    ("intel_stats", st.dns_intel.stats_json()),
                    ("live_proxy", live_proxy),
                    ("shield_config", shield_cfg),
                    ("runtime", runtime),
                    ("unbound", unbound),
                    ("policies", Value::Array(rules)),
                    ("feeds", Value::Array(feeds)),
                ]),
            )
        }

        ("POST", "/api/v1/dns/query") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let domain = b.get_str("domain").unwrap_or("");
            if !crate::dns::is_valid_fqdn(domain) {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid domain name".into()))]));
            }
            let zone = b.get_str("zone").unwrap_or("lan");
            let qtype = b.get_str("qtype").unwrap_or("A");
            let nxd = b.get("nxdomain_rate").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let ttl = b.get_u64("ttl_secs").unwrap_or(300) as u32;
            let anon = st.dns_intel.anonymize_logs;
            let assessment = st.dns_intel.evaluate(domain, zone, client_ip, qtype, nxd, ttl, true);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "dns_eval", zone, assessment.action.as_str(), "domain scored");
            ("200 OK", assessment.to_json(anon))
        }

        ("POST", "/api/v1/dns/rules") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_dns() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let action = match b.get_str("action").and_then(DnsAction::parse) {
                Some(a) => a,
                None => return ("400 Bad Request", obj(vec![("error", Value::String("invalid dns action".into()))])),
            };
            let rule = DnsPolicyRule {
                id: b.get_str("id").unwrap_or("dns-rule").into(),
                domain_pattern: b.get_str("domain_pattern").unwrap_or("").into(),
                action,
                zone: b.get_str("zone").filter(|s| !s.is_empty()).map(str::to_string),
                device_ip: b.get_str("device_ip").filter(|s| !s.is_empty()).map(str::to_string),
                ttl_secs: b.get_u64("ttl_secs").unwrap_or(300) as u32,
                reason: b.get_str("reason").unwrap_or("manual").into(),
            };
            if rule.domain_pattern.is_empty() {
                return ("400 Bad Request", obj(vec![("error", Value::String("missing domain_pattern".into()))]));
            }
            st.dns_intel.policies.retain(|p| p.id != rule.id);
            st.dns_intel.policies.push(rule);
            st.dns_intel.cache.clear();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "upsert_dns_rule", "dns", "ok", "dns policy updated");
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }

        ("POST", "/api/v1/dns/feeds") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_dns() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let feed = DnsFeed {
                id: b.get_str("id").unwrap_or("feed").into(),
                name: b.get_str("name").unwrap_or("Custom Feed").into(),
                license: b.get_str("license").unwrap_or("unverified").into(),
                attribution: b.get_str("attribution").unwrap_or("").into(),
                version: b.get_str("version").unwrap_or("1").into(),
                enabled: b.get_bool("enabled").unwrap_or(true),
                entry_count: b.get_u64("entry_count").unwrap_or(0) as usize,
                expires_at: now_epoch() + 86400 * 7,
                health: "healthy".into(),
            };
            st.dns_intel.feeds.retain(|f| f.id != feed.id);
            st.dns_intel.feeds.push(feed);
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }

        ("POST", "/api/v1/dns/feedback") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_dns() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let domain = b.get_str("domain").unwrap_or("");
            let action = match b.get_str("action").and_then(DnsAction::parse) {
                Some(a) => a,
                None => return ("400 Bad Request", obj(vec![("error", Value::String("invalid action".into()))])),
            };
            st.dns_intel.submit_feedback(domain, action);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "dns_feedback", "dns_intel", "ok", "override stored");
            ("200 OK", obj(vec![("ok", Value::Bool(true))]))
        }

        ("POST", "/api/v1/dns/privacy") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_dns() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            if let Some(a) = b.get_bool("anonymize_logs") {
                st.dns_intel.anonymize_logs = a;
            }
            if let Some(ext) = b.get_bool("external_ai_enabled") {
                st.dns_intel.external_ai_enabled = ext;
            }
            ("200 OK", obj(vec![("ok", Value::Bool(true)), ("anonymize_logs", Value::Bool(st.dns_intel.anonymize_logs))]))
        }

        ("GET", "/api/v1/dns/benchmark") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            ("200 OK", run_evaluation_and_benchmark(2000))
        }
        ("POST", "/api/v1/dns/upstreams") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_dns() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let mut shield = crate::dns_shield::load_config();
            if let Value::Object(ref mut m) = shield {
                if let Some(v) = b.get("upstream_dns").cloned() { m.insert("upstream_dns".into(), v); }
                if let Some(v) = b.get_bool("dot_enabled") { m.insert("dot_enabled".into(), Value::Bool(v)); }
                if let Some(v) = b.get_bool("dnssec_enabled") { m.insert("dnssec_enabled".into(), Value::Bool(v)); }
                if let Some(v) = b.get_str("mode") { m.insert("mode".into(), Value::String(v.into())); }
            }
            if let Err(e) = crate::dns_shield::save_config(&shield) {
                return ("400 Bad Request", obj(vec![("error", Value::String(e))]));
            }
            let apply_res = st.fw_socket.as_ref().and_then(|s| crate::ipc::call_agent(s, &obj(vec![("op", Value::String("dns_shield_apply".into())), ("correlation_id", Value::String(cid.into()))])).ok());
            st.audit.record(cid, &sess.username, sess.role.as_str(), "dns_upstreams_update", "dns", "ok", "updated upstreams/DNSSEC/DoT");
            ("200 OK", obj(vec![("saved", Value::Bool(true)), ("config", shield), ("applied", apply_res.unwrap_or(Value::Null))]))
        }

        ("GET", "/api/v1/ai") => {
            if let Err(e) = require_auth(st, req, false) {
                return e;
            }
            (
                "200 OK",
                obj(vec![
                    ("config", st.ai_config.to_public_json()),
                    ("proposals", Value::Array(st.ai_proposals.iter().map(|p| p.to_json()).collect())),
                ]),
            )
        }

        ("POST", "/api/v1/ai/config") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_ai() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let mut next=match st.ai_config.provider_patch(&b) {
                Ok(c)=>c,
                Err(e)=>return ("400 Bad Request",obj(vec![("error",Value::String(e))])),
            };
            let mode=match b.get("mode") {
                None=>st.ai_config.mode,
                Some(v)=>match v.as_str().and_then(AiMode::parse) {
                    Some(m)=>m,
                    None=>return ("400 Bad Request",obj(vec![("error",Value::String("Invalid AI operational mode".into()))])),
                },
            };
            // A mode-only operation (including emergency stop) must never require
            // an external provider, a model, or a newly entered credential.
            if b.as_object().map(|m|m.len()==1 && m.contains_key("mode")).unwrap_or(false) {
                if let Err(e)=crate::dns_shield::save_ai_mode(mode) {return ("500 Internal Server Error",obj(vec![("error",Value::String(e))]));}
                st.ai_config.mode=mode;
                st.audit.record(cid,&sess.username,sess.role.as_str(),"update_ai_mode",mode.as_str(),"ok","AI mode updated");
                return ("200 OK",st.ai_config.to_public_json());
            }
            let sec=match st.store.load_secrets(){Ok(v)=>v,Err(e)=>return ("500 Internal Server Error",obj(vec![("error",Value::String(e))]))};
            let record=sec.get("ai_provider_settings").unwrap_or(&Value::Null);
            let key=match next.draft_key(record,&b){
                Ok(k)=>k,Err(e)=>return ("400 Bad Request",obj(vec![("error",Value::String(e))])),
            };
            if next.provider.needs_key() && key.is_none() {
                return ("400 Bad Request",obj(vec![("error",Value::String("API key required for the selected provider".into()))]));
            }
            if next.provider!=AiProvider::Disabled && next.model.is_empty(){
                return ("400 Bad Request",obj(vec![("error",Value::String("Select a model returned by the provider".into()))]));
            }
            let mut map=sec.as_object().cloned().unwrap_or_default();
            map.insert("ai_provider_settings".into(),next.credentials_record(key.as_deref()));
            // The old single unscoped key must not be sent to a different provider.
            map.remove("ai_api_key");
            if let Err(e)=st.store.save_secrets(&Value::Object(map)){return ("500 Internal Server Error",obj(vec![("error",Value::String(e))]));}
            if let Err(e)=crate::dns_shield::save_ai_mode(mode) {
                let _=st.store.save_secrets(&sec);
                return ("500 Internal Server Error",obj(vec![("error",Value::String(e))]));
            }
            next.mode=mode;
            next.has_api_key=key.is_some();
            st.ai_config=next;
            st.audit.record(cid,&sess.username,sess.role.as_str(),"update_ai_config",st.ai_config.provider.as_str(),"ok","AI provider settings saved securely");
            ("200 OK", st.ai_config.to_public_json())
        }

        ("GET", "/api/v1/ai/models") | ("POST", "/api/v1/ai/models") => {
            let sess = match require_auth(st, req, req.method == "POST") {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_ai() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let draft=if req.method=="POST" {match parse_body_json(req){Ok(v)=>v,Err(e)=>return ("400 Bad Request",obj(vec![("error",Value::String(e))]))}}else{obj(vec![])};
            let cfg=match st.ai_config.provider_patch(&draft){Ok(v)=>v,Err(e)=>return ("400 Bad Request",obj(vec![("error",Value::String(e))]))};
            let secrets=match st.store.load_secrets(){Ok(v)=>v,Err(e)=>return ("500 Internal Server Error",obj(vec![("error",Value::String(e))]))};
            let key=match cfg.draft_key(secrets.get("ai_provider_settings").unwrap_or(&Value::Null),&draft) {
                Ok(v)=>v,Err(e)=>return ("400 Bad Request",obj(vec![("error",Value::String(e))])),
            };
            match ai::discover_models(&cfg, key.as_deref()) {
                Ok(v) => ("200 OK", v),
                Err(e) => ("502 Bad Gateway", obj(vec![("ok", Value::Bool(false)), ("error", Value::String(e))])),
            }
        }

        ("POST", "/api/v1/ai/test") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_ai() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let draft=match parse_body_json(req){Ok(v)=>v,Err(e)=>return ("400 Bad Request",obj(vec![("error",Value::String(e))]))};
            let cfg=match st.ai_config.provider_patch(&draft){Ok(v)=>v,Err(e)=>return ("400 Bad Request",obj(vec![("error",Value::String(e))]))};
            let secrets=match st.store.load_secrets(){Ok(v)=>v,Err(e)=>return ("500 Internal Server Error",obj(vec![("error",Value::String(e))]))};
            let key=match cfg.draft_key(secrets.get("ai_provider_settings").unwrap_or(&Value::Null),&draft){Ok(v)=>v,Err(e)=>return ("400 Bad Request",obj(vec![("error",Value::String(e))]))};
            match ai::test_connection(&cfg,key.as_deref()) {
                Ok(v)=>("200 OK",v),
                Err(e)=>("502 Bad Gateway",obj(vec![("ok",Value::Bool(false)),("error",Value::String(e))])),
            }
        }

        ("POST", "/api/v1/ai/chat") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let prompt = b.get_str("prompt").unwrap_or("");
            let ctx = format!(
                "fw_rules={} nat_rules={} dns_queries={} dns_blocked={} zones={}",
                st.policy.rules.len(),
                st.policy.nat_rules.len(),
                st.dns_intel.total_queries,
                st.dns_intel.total_blocked,
                st.zones.len()
            );
            let key = st.ai_api_key();
            let t0 = Instant::now();
            let prov = st.ai_config.provider.as_str().to_string();
            let model = st.ai_config.model.clone();
            match ai::chat(&st.ai_config, key.as_deref(), prompt, &ctx) {
                Ok(res) => {
                    let ms = t0.elapsed().as_millis() as u64;
                    let est_tok = ((prompt.len() + res.get_str("reply").unwrap_or("").len()) / 4) as u64;
                    let inj = res.get_bool("injection_detected").unwrap_or(false);
                    st.ai_config.record_call(&prov, &model, ms, !inj, if inj { "blocked_injection" } else { "chat ok" }, est_tok);
                    st.audit.record(
                        cid,
                        &sess.username,
                        sess.role.as_str(),
                        "ai_chat",
                        &prov,
                        if inj { "blocked_injection" } else { "ok" },
                        "contextual assistant query",
                    );
                    ("200 OK", res)
                }
                Err(e) => {
                    let ms = t0.elapsed().as_millis() as u64;
                    st.ai_config.record_call(&prov, &model, ms, false, &e, 0);
                    if st.ai_config.fallback_local {
                        let (reply, _) = ai::local_advisory_reply(prompt, &ctx, st.ai_config.mode);
                        return ("200 OK", obj(vec![
                            ("reply", Value::String(reply)),
                            ("source", Value::String("local_fallback".into())),
                            ("provider_error", Value::String(e)),
                            ("injection_detected", Value::Bool(false)),
                        ]));
                    }
                    ("502 Bad Gateway", obj(vec![("error", Value::String(e))]))
                }
            }
        }

        ("POST", "/api/v1/agl/check") | ("POST", "/api/v1/agl/compile") => {
            if let Err(e) = require_auth(st, req, true) {
                return e;
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let src = b.get_str("source").unwrap_or("");
            match agl::check_and_compile(src) {
                Ok(ir) => (
                    "200 OK",
                    obj(vec![("ok", Value::Bool(true)), ("ir", ir.to_json())]),
                ),
                Err(diags) => {
                    let list = diags
                        .into_iter()
                        .map(|d| {
                            obj(vec![
                                ("code", Value::String(d.code.into())),
                                ("line", Value::Number(d.span.line as f64)),
                                ("col", Value::Number(d.span.col as f64)),
                                ("message", Value::String(d.message)),
                            ])
                        })
                        .collect();
                    (
                        "400 Bad Request",
                        obj(vec![("ok", Value::Bool(false)), ("diagnostics", Value::Array(list))]),
                    )
                }
            }
        }

        ("GET", "/api/v1/configuration/backup") | ("GET", "/api/v1/backup/export") | ("POST", "/api/v1/backup/export") => {
            let sess = match require_auth(st, req, false) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            match st.store.export_backup() {
                Ok(mut bundle) => {
                    if let Value::Object(ref mut m) = bundle {
                        m.insert("firewall_policy".into(), st.policy.to_json());
                        m.insert("services".into(), obj(vec![
                            ("dhcpv4", crate::services::load_dhcpv4()),
                            ("unbound", crate::services::load_unbound()),
                            ("ntp", crate::services::load_ntp()),
                            ("dhcpv6_ra", crate::services::load_dhcpv6_ra()),
                        ]));
                        m.insert("dns_shield".into(), crate::dns_shield::load_config());
                        m.insert("content_shield".into(), crate::content_shield::load_config());
                        m.insert("tunnel_guardian".into(), crate::tunnel_guardian::load_config());
                        m.insert("browser_shield".into(), crate::browser_shield::load_state());
                        m.insert("session_policy".into(), st.auth.get_session_policy().to_json());
                    }
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "backup_export", "config", "ok", "backup exported (config + firewall_policy + services, no secrets)");
                    ("200 OK", bundle)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }

        ("POST", "/api/v1/backup/preview") | ("POST", "/api/v1/configuration/backup/preview") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(raw_b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let (hdr_ver, b) = if let Some(hex_s) = raw_b.get_str("container_hex") {
                let pw = raw_b.get_str("password").unwrap_or("");
                let clean = hex_s.trim();
                if clean.len() % 2 != 0 {
                    return ("400 Bad Request", obj(vec![("error", Value::String("invalid container hex".into()))]));
                }
                let mut bytes = Vec::with_capacity(clean.len() / 2);
                for i in (0..clean.len()).step_by(2) {
                    let Ok(byte) = u8::from_str_radix(&clean[i..i + 2], 16) else {
                        return ("400 Bad Request", obj(vec![("error", Value::String("invalid hex byte".into()))]));
                    };
                    bytes.push(byte);
                }
                match crate::backup::decrypt_backup(&bytes, pw) {
                    Ok((hdr, dec)) => (hdr.get_str("aegis_version").unwrap_or(st.version).to_string(), dec),
                    Err(e) => return ("400 Bad Request", obj(vec![("ok", Value::Bool(false)), ("error", Value::String(e))])),
                }
            } else {
                (st.version.to_string(), raw_b)
            };
            let mut sections = Vec::new();
            if let Some(m) = b.as_object() {
                for k in m.keys() {
                    sections.push(Value::String(k.clone()));
                }
            }
            let policy_ok = b.get("firewall_policy").map(|p| crate::policy::FirewallPolicy::from_json(p).is_ok()).unwrap_or(true);
            ("200 OK", obj(vec![
                ("ok", Value::Bool(true)),
                ("compatible", Value::Bool(policy_ok)),
                ("source_version", Value::String(hdr_ver)),
                ("target_version", Value::String(st.version.into())),
                ("sections", Value::Array(sections)),
            ]))
        }

        ("POST", "/api/v1/configuration/restore") | ("POST", "/api/v1/backup/restore") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(raw_b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let b = if let Some(hex_s) = raw_b.get_str("container_hex") {
                let pw = raw_b.get_str("password").unwrap_or("");
                let clean = hex_s.trim();
                if clean.len() % 2 != 0 {
                    return ("400 Bad Request", obj(vec![("error", Value::String("invalid container hex".into()))]));
                }
                let mut bytes = Vec::with_capacity(clean.len() / 2);
                for i in (0..clean.len()).step_by(2) {
                    let Ok(byte) = u8::from_str_radix(&clean[i..i + 2], 16) else {
                        return ("400 Bad Request", obj(vec![("error", Value::String("invalid hex byte".into()))]));
                    };
                    bytes.push(byte);
                }
                match crate::backup::decrypt_backup(&bytes, pw) {
                    Ok((_hdr, dec)) => dec,
                    Err(e) => return ("400 Bad Request", obj(vec![("error", Value::String(e))])),
                }
            } else {
                raw_b
            };
            match st.store.restore_backup(&b) {
                Ok(snap) => {
                    let mut restored_policy = false;
                    if let Some(pol_json) = b.get("firewall_policy") {
                        if let Ok(pol) = crate::policy::FirewallPolicy::from_json(pol_json) {
                            st.policy = pol;
                            restored_policy = true;
                        }
                    }
                    if let Some(svcs) = b.get("services") {
                        if let Some(d) = svcs.get("dhcpv4") { let _ = crate::services::save_dhcpv4(d); }
                        if let Some(u) = svcs.get("unbound") { let _ = crate::services::save_unbound(u); }
                        if let Some(n) = svcs.get("ntp") { let _ = crate::services::save_ntp(n); }
                        if let Some(r) = svcs.get("dhcpv6_ra") { let _ = crate::services::save_dhcpv6_ra(r); }
                    }
                    if let Some(v) = b.get("dns_shield") { let _ = crate::dns_shield::save_config(v); }
                    if let Some(v) = b.get("tunnel_guardian") { let _ = crate::tunnel_guardian::save_config(v); }
                    if let Some(v) = b.get("browser_shield") { let _ = crate::browser_shield::save_state(v); }
                    if let Some(sp) = b.get("session_policy") { if let Ok(pol) = crate::auth::SessionPolicy::from_json(sp) { let _ = st.auth.set_session_policy(pol); } }
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "backup_restore", "config", "ok", &snap);
                    ("200 OK", obj(vec![("ok", Value::Bool(true)), ("snapshot", Value::String(snap)), ("firewall_policy_restored", Value::Bool(restored_policy))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("GET", "/api/v1/avi/findings") => {
            let sess = match require_auth(st, req, false) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_read_audit() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let qs = req.query.as_str();
            let qp = |k: &str| qs.split('&').find_map(|kv| kv.split_once('=').filter(|(a, _)| *a == k).map(|(_, v)| v.to_string()));
            let page = qp("page").and_then(|v| v.parse::<usize>().ok()).unwrap_or(1);
            let limit = qp("limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(100);
            let search = qp("q");
            let state_f = qp("state");
            let sev_f = qp("severity");
            ("200 OK", crate::avi::findings_query(page, limit, search.as_deref(), state_f.as_deref(), sev_f.as_deref()))
        }
        ("POST", "/api/v1/avi/refresh") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let tmp_json = std::path::PathBuf::from("/tmp/aegis-debian-tracker.json");
            let now = crate::auth::now_epoch();
            let dl = Command::new("curl")
                .args(["-fsSL", "--max-time", "90", "-o", "/tmp/aegis-debian-tracker.json", "https://security-tracker.debian.org/tracker/data/json"])
                .output();
            match dl {
                Ok(o) if o.status.success() && tmp_json.exists() => {
                    let script = include_str!("../scripts/avi-import-debian.py");
                    let script_p = std::path::PathBuf::from("/tmp/aegis-avi-import.py");
                    let _ = fs::write(&script_p, script);
                    let imp = Command::new("python3")
                        .args(["/tmp/aegis-avi-import.py", "/tmp/aegis-debian-tracker.json", "--retrieved-at", &now.to_string(), "--output", "/var/lib/aegis/avi/advisories.json"])
                        .output();
                    let _ = fs::remove_file(&tmp_json);
                    let _ = fs::remove_file(&script_p);
                    match imp {
                        Ok(io) if io.status.success() => {
                            st.audit.record(cid, &sess.username, sess.role.as_str(), "avi_refresh", "debian-tracker", "ok", "imported");
                            ("200 OK", crate::avi::findings())
                        }
                        Ok(io) => ("500 Internal Server Error", obj(vec![("error", Value::String(String::from_utf8_lossy(&io.stderr).trim().to_string()))])),
                        Err(e) => ("500 Internal Server Error", obj(vec![("error", Value::String(e.to_string()))])),
                    }
                }
                Ok(o) => ("502 Bad Gateway", obj(vec![("error", Value::String(format!("Debian Security Tracker download failed: {}", String::from_utf8_lossy(&o.stderr).trim())))])),
                Err(e) => ("502 Bad Gateway", obj(vec![("error", Value::String(format!("curl failed: {e}")))])),
            }
        }
        ("GET", "/api/v1/avi/remediation-plan") => {
            let sess = match require_auth(st, req, false) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_read_audit() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            ("200 OK", crate::avi::remediation_plan())
        }
        ("POST", "/api/v1/avi/accept-risk") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let cve = b.get_str("cve").unwrap_or("");
            let reason = b.get_str("reason").unwrap_or("Accepted by administrator");
            match crate::avi::accept_risk(std::path::Path::new("/var/lib/aegis/avi/accepted_risk.json"), cve, reason, &sess.username) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "avi_accept_risk", cve, "ok", reason);
                    ("200 OK", obj(vec![("ok", Value::Bool(true)), ("cve", Value::String(cve.into()))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/avi/connectors") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", obj(vec![("connectors", crate::avi::load_connectors(std::path::Path::new("/var/lib/aegis/avi/connectors.json")))]))
        }
        ("POST", "/api/v1/avi/connectors") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let Some(arr) = b.get("connectors") else {
                return ("400 Bad Request", obj(vec![("error", Value::String("missing connectors".into()))]));
            };
            match crate::avi::save_connectors(std::path::Path::new("/var/lib/aegis/avi/connectors.json"), arr) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "avi_connectors", "config", "ok", "saved");
                    ("200 OK", obj(vec![("ok", Value::Bool(true))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/avi/ai-analyze") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_read_audit() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let q = parse_body_json(req).ok().and_then(|b| b.get_str("question").map(str::to_string)).unwrap_or_default();
            ("200 OK", crate::avi::ai_analyze_question(&q))
        }

        ("GET", "/api/v1/audit") => {
            let sess = match require_auth(st, req, false) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_read_audit() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            ("200 OK", obj(vec![("entries", Value::Array(st.audit.recent(100)))]))
        }

        ("GET", "/api/v1/users") => {
            let sess = match require_auth(st, req, false) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            ("200 OK", obj(vec![("users", Value::Array(st.auth.list_users()))]))
        }

        ("POST", "/api/v1/users") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let u = b.get_str("username").unwrap_or("");
            let p = b.get_str("password").unwrap_or("");
            let r = match b.get_str("role").and_then(Role::parse) {
                Some(r) => r,
                None => return ("400 Bad Request", obj(vec![("error", Value::String("invalid role".into()))])),
            };
            match st.auth.create_user(u, p, r) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "create_user", u, "ok", r.as_str());
                    ("201 Created", obj(vec![("ok", Value::Bool(true))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/users/disable") => {
            let sess = match require_auth(st, req, true) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let u = b.get_str("username").unwrap_or("").trim();
            let dis = b.get_bool("disabled").unwrap_or(true);
            if u.is_empty() || (dis && u == sess.username) {
                return ("400 Bad Request", obj(vec![("error", Value::String("cannot disable active administrator session".into()))]));
            }
            match st.auth.set_user_disabled(u, dis) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "user_disable", u, "ok", if dis { "disabled" } else { "enabled" });
                    ("200 OK", obj(vec![("ok", Value::Bool(true)), ("username", Value::String(u.into())), ("disabled", Value::Bool(dis))]))
                }
                Err(e) => ("404 Not Found", obj(vec![("error", Value::String(e))])),
            }
        }

        // ---- Phase 17.3: Active Defense ----
        ("GET", "/api/v1/active-defense") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let ad = crate::active_defense::ActiveDefenseState::load_from(std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH));
            ("200 OK", ad.to_json(&st.data_dir.join("audit.jsonl"), std::path::Path::new("/var/log/suricata/eve.json")))
        }
        ("POST", "/api/v1/active-defense/config") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH);
            let mut ad = crate::active_defense::ActiveDefenseState::load_from(p);
            if let Some(en) = b.get_bool("enabled") { ad.enabled = en; }
            if let Some(m) = b.get_str("mode") {
                if matches!(m, "detect" | "assisted" | "autonomous") { ad.mode = m.into(); }
            }
            if let Some(th) = b.get_u64("score_threshold") { ad.score_threshold = th.clamp(10, 100) as u32; }
            if let Some(ttl) = b.get_u64("default_ttl_secs") { ad.default_ttl_secs = ttl.clamp(60, 86400 * 30); }
            if let Some(cf) = b.get_bool("community_feed_opt_in") { ad.community_feed_opt_in = cf; }
            ad.push_history(&sess.username, "config_update", "active_defense", "ok", &format!("mode={} threshold={}", ad.mode, ad.score_threshold));
            let _ = ad.save_to(p);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "ad_config", "active_defense", "ok", &ad.mode);
            ("200 OK", ad.to_json(&st.data_dir.join("audit.jsonl"), std::path::Path::new("/var/log/suricata/eve.json")))
        }
        ("POST", "/api/v1/active-defense/block") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH);
            let mut ad = crate::active_defense::ActiveDefenseState::load_from(p);
            let ip = b.get_str("ip").unwrap_or("");
            let reason = b.get_str("reason").unwrap_or("Bloqueio manual via Active Defense");
            let category = b.get_str("category").unwrap_or("manual");
            let score = b.get_u64("score").unwrap_or(85) as u32;
            let ttl = b.get_u64("ttl_secs").or(Some(ad.default_ttl_secs));
            match ad.block_ip(ip, reason, category, "admin", score, ttl, &sess.username) {
                Ok(norm) => {
                    let _ = ad.save_to(p);
                    let sync_res = if let Some(ref sock) = st.fw_socket {
                        crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("active_defense_sync".into()))])).ok()
                    } else { None };
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "ad_block_ip", &norm, "ok", reason);
                    let ad2 = crate::active_defense::ActiveDefenseState::load_from(p);
                    let mut resp = ad2.to_json(&st.data_dir.join("audit.jsonl"), std::path::Path::new("/var/log/suricata/eve.json"));
                    if let Value::Object(ref mut m) = resp {
                        m.insert("nft_sync".into(), sync_res.unwrap_or(Value::Null));
                    }
                    ("200 OK", resp)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/active-defense/unblock") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH);
            let mut ad = crate::active_defense::ActiveDefenseState::load_from(p);
            let ip = b.get_str("ip").unwrap_or("");
            match ad.unblock_ip(ip, &sess.username) {
                Ok(()) => {
                    let _ = ad.save_to(p);
                    if let Some(ref sock) = st.fw_socket {
                        let _ = crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("active_defense_sync".into()))]));
                    }
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "ad_unblock_ip", ip, "ok", "unblocked");
                    let ad2 = crate::active_defense::ActiveDefenseState::load_from(p);
                    ("200 OK", ad2.to_json(&st.data_dir.join("audit.jsonl"), std::path::Path::new("/var/log/suricata/eve.json")))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/active-defense/whitelist") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH);
            let mut ad = crate::active_defense::ActiveDefenseState::load_from(p);
            match ad.add_whitelist(b.get_str("ip").unwrap_or(""), b.get_str("label").unwrap_or(""), &sess.username) {
                Ok(norm) => {
                    let _ = ad.save_to(p);
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "ad_whitelist_add", &norm, "ok", "added");
                    ("200 OK", ad.to_json(&st.data_dir.join("audit.jsonl"), std::path::Path::new("/var/log/suricata/eve.json")))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/active-defense/whitelist/delete") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH);
            let mut ad = crate::active_defense::ActiveDefenseState::load_from(p);
            match ad.remove_whitelist(b.get_str("ip").unwrap_or(""), &sess.username) {
                Ok(()) => {
                    let _ = ad.save_to(p);
                    ("200 OK", ad.to_json(&st.data_dir.join("audit.jsonl"), std::path::Path::new("/var/log/suricata/eve.json")))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/active-defense/investigate") => {
            if let Err(e) = require_auth(st, req, true) { return e; }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let ad = crate::active_defense::ActiveDefenseState::load_from(std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH));
            match ad.investigate_ip(b.get_str("ip").unwrap_or(""), &st.data_dir.join("audit.jsonl"), std::path::Path::new("/var/log/suricata/eve.json")) {
                Ok(v) => ("200 OK", v),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/active-defense/sync") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-fw-agent socket indisponível".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("active_defense_sync".into()))])) {
                Ok(v) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "ad_nft_sync", "inet aegis_active_defense", "ok", "manual sync");
                    ("200 OK", v)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/active-defense/policies") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() {
                return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let p = std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH);
            let mut ad = crate::active_defense::ActiveDefenseState::load_from(p);
            let pid = b.get_str("id").unwrap_or("");
            if let Some(pol) = ad.policies.iter_mut().find(|x| x.id == pid) {
                if let Some(en) = b.get_bool("enabled") { pol.enabled = en; }
                if let Some(th) = b.get_u64("score_threshold") { pol.score_threshold = th.clamp(10, 100) as u32; }
                if let Some(d) = b.get_u64("duration_secs") { pol.duration_secs = d.clamp(60, 86400 * 30); }
                if let Some(act) = b.get_str("action") {
                    if matches!(act, "alert" | "block" | "quarantine") { pol.action = act.into(); }
                }
                ad.push_history(&sess.username, "policy_update", pid, "ok", "updated policy");
                let _ = ad.save_to(p);
                ("200 OK", ad.to_json(&st.data_dir.join("audit.jsonl"), std::path::Path::new("/var/log/suricata/eve.json")))
            } else {
                ("404 Not Found", obj(vec![("error", Value::String("política não encontrada".into()))]))
            }
        }
        // ---- Phase 17.3: Integrations Persistence (Zabbix, Grafana, Prometheus) ----
        ("GET", "/api/v1/integrations/zabbix") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let path = st.data_dir.join("integrations/zabbix.json");
            let mut v = std::fs::read_to_string(&path).ok().and_then(|r| json::parse(&r).ok()).unwrap_or_else(|| obj(vec![
                ("enabled", Value::Bool(false)),
                ("server_url", Value::String("".into())),
                ("host_name", Value::String("aegis-fw-01".into())),
                ("host_group", Value::String("Firewalls/AEGIS".into())),
                ("poll_interval_secs", Value::Number(60.0)),
                ("mode", Value::String("http_agent_pull".into())),
            ]));
            let has_tok = st.store.get_secret("zabbix_api_token").ok().flatten().is_some();
            if let Value::Object(ref mut m) = v {
                m.insert("token_configured".into(), Value::Bool(has_tok));
                m.insert("template_download_url".into(), Value::String("/api/v1/integrations/zabbix/template.yaml".into()));
                m.insert("template_json_url".into(), Value::String("/api/v1/monitoring/zabbix".into()));
            }
            ("200 OK", v)
        }
        ("POST", "/api/v1/integrations/zabbix/config") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() { return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            if let Some(tok) = b.get_str("api_token").filter(|t| !t.trim().is_empty()) {
                let _ = st.store.set_secret("zabbix_api_token", tok.trim());
            }
            let saved = obj(vec![
                ("enabled", Value::Bool(b.get_bool("enabled").unwrap_or(false))),
                ("server_url", Value::String(b.get_str("server_url").unwrap_or("").trim().into())),
                ("host_name", Value::String(b.get_str("host_name").unwrap_or("aegis-fw-01").trim().into())),
                ("host_group", Value::String(b.get_str("host_group").unwrap_or("Firewalls/AEGIS").trim().into())),
                ("poll_interval_secs", Value::Number(b.get_u64("poll_interval_secs").unwrap_or(60).clamp(15, 3600) as f64)),
                ("mode", Value::String(b.get_str("mode").unwrap_or("http_agent_pull").into())),
            ]);
            let _ = crate::store::atomic_write_file(&st.data_dir.join("integrations/zabbix.json"), saved.to_json_string().as_bytes(), Some(0o640));
            st.audit.record(cid, &sess.username, sess.role.as_str(), "zabbix_config", "zabbix", "ok", "saved (token redacted)");
            ("200 OK", saved)
        }
        ("GET", "/api/v1/integrations/grafana") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let path = st.data_dir.join("integrations/grafana.json");
            let mut v = std::fs::read_to_string(&path).ok().and_then(|r| json::parse(&r).ok()).unwrap_or_else(|| obj(vec![
                ("enabled", Value::Bool(false)),
                ("server_url", Value::String("".into())),
                ("datasource_name", Value::String("AEGIS Prometheus".into())),
                ("org_id", Value::Number(1.0)),
            ]));
            let has_tok = st.store.get_secret("grafana_api_token").ok().flatten().is_some();
            let dashboards = [
                ("executive-overview.json", "Executive Overview"),
                ("system-health.json", "System Health"),
                ("network-multiwan.json", "Network & Multi-WAN"),
                ("firewall-nat.json", "Firewall & NAT"),
                ("dns-intelligence.json", "DNS Intelligence"),
                ("ids-ips-threats.json", "IDS/IPS & Threats"),
                ("hyperlayer-l1-l10.json", "HyperLayer L1–L10"),
                ("vpn-connectors.json", "VPN & Connectors"),
                ("ha-agp.json", "HA Cluster & AGP"),
                ("ai-reports.json", "AI & Reports"),
            ].iter().map(|(f, t)| obj(vec![
                ("file", Value::String((*f).into())),
                ("title", Value::String((*t).into())),
                ("download_url", Value::String(format!("/api/v1/integrations/grafana/dashboards/{f}"))),
            ])).collect();
            if let Value::Object(ref mut m) = v {
                m.insert("token_configured".into(), Value::Bool(has_tok));
                m.insert("dashboards".into(), Value::Array(dashboards));
            }
            ("200 OK", v)
        }
        ("POST", "/api/v1/integrations/grafana/config") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() { return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            if let Some(tok) = b.get_str("api_token").filter(|t| !t.trim().is_empty()) {
                let _ = st.store.set_secret("grafana_api_token", tok.trim());
            }
            let saved = obj(vec![
                ("enabled", Value::Bool(b.get_bool("enabled").unwrap_or(false))),
                ("server_url", Value::String(b.get_str("server_url").unwrap_or("").trim().into())),
                ("datasource_name", Value::String(b.get_str("datasource_name").unwrap_or("AEGIS Prometheus").trim().into())),
                ("org_id", Value::Number(b.get_u64("org_id").unwrap_or(1) as f64)),
            ]);
            let _ = crate::store::atomic_write_file(&st.data_dir.join("integrations/grafana.json"), saved.to_json_string().as_bytes(), Some(0o640));
            st.audit.record(cid, &sess.username, sess.role.as_str(), "grafana_config", "grafana", "ok", "saved (token redacted)");
            ("200 OK", saved)
        }
        ("GET", "/api/v1/integrations/prometheus") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let path = st.data_dir.join("integrations/prometheus.json");
            let mut v = std::fs::read_to_string(&path).ok().and_then(|r| json::parse(&r).ok()).unwrap_or_else(|| obj(vec![
                ("enabled", Value::Bool(true)),
                ("scrape_interval_secs", Value::Number(15.0)),
                ("auth_mode", Value::String("session_or_token".into())),
                ("endpoint", Value::String("/metrics".into())),
            ]));
            if let Value::Object(ref mut m) = v {
                m.insert("scrape_config_url".into(), Value::String("/api/v1/integrations/prometheus/scrape.yml".into()));
            }
            ("200 OK", v)
        }
        ("POST", "/api/v1/integrations/prometheus/config") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() { return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let saved = obj(vec![
                ("enabled", Value::Bool(b.get_bool("enabled").unwrap_or(true))),
                ("scrape_interval_secs", Value::Number(b.get_u64("scrape_interval_secs").unwrap_or(15).clamp(5, 300) as f64)),
                ("auth_mode", Value::String(b.get_str("auth_mode").unwrap_or("session_or_token").into())),
                ("endpoint", Value::String("/metrics".into())),
            ]);
            let _ = crate::store::atomic_write_file(&st.data_dir.join("integrations/prometheus.json"), saved.to_json_string().as_bytes(), Some(0o640));
            ("200 OK", saved)
        }
        // ---- Phase 17.3 Master: Protocol Suite, OS/Kernel/HW/Services/Tasks, Connection Trace ----
        ("GET", "/api/v1/protocols/registry") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::protocols::registry_json())
        }
        ("POST", "/api/v1/protocols/validate") | ("POST", "/api/v1/protocols/test") => {
            if let Err(e) = require_auth(st, req, true) { return e; }
            ("200 OK", crate::protocols::validate_suite())
        }
        ("POST", "/api/v1/protocols/component/action") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error_code", Value::String("ERR_FORBIDDEN".into())), ("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error_code", Value::String("ERR_INVALID_REQUEST".into())), ("error", Value::String("invalid JSON".into()))]));
            };
            let id = b.get_str("id").unwrap_or("").trim();
            let action = b.get_str("action").unwrap_or("").trim();
            match crate::protocols::component_action(id, action, &b, &sess.username) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "protocol_action", id, "ok", action);
                    ("200 OK", r)
                }
                Err((code, msg)) => {
                    let status = match code {
                        "ERR_PROTECTED_COMPONENT" | "ERR_POLICY_FORBIDDEN" => "403 Forbidden",
                        "ERR_DEPENDENCY_BLOCKED" => "409 Conflict",
                        _ => "400 Bad Request",
                    };
                    (status, obj(vec![("error_code", Value::String(code.into())), ("error", Value::String(msg))]))
                }
            }
        }
        ("GET", "/api/v1/system/os") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::sys_manager::os_info_json())
        }
        ("GET", "/api/v1/system/kernel") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::sys_manager::kernel_info_json())
        }
        ("POST", "/api/v1/system/kernel/validate") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            let k = crate::sys_manager::kernel_info_json();
            let running = k.get_str("running").unwrap_or("");
            let grub_ok = std::path::Path::new("/boot/grub/grub.cfg").exists();
            let mod_ok = !running.is_empty() && std::path::Path::new(&format!("/lib/modules/{running}")).exists();
            let initrd_ok = !running.is_empty() && std::path::Path::new(&format!("/boot/initrd.img-{running}")).exists();
            st.audit.record(cid, &sess.username, sess.role.as_str(), "kernel_validate", running, if grub_ok && mod_ok && initrd_ok { "ok" } else { "warn" }, "boot & recovery check");
            ("200 OK", obj(vec![
                ("ok", Value::Bool(grub_ok && mod_ok && initrd_ok)),
                ("running", Value::String(running.into())),
                ("grub_cfg_present", Value::Bool(grub_ok)),
                ("modules_present", Value::Bool(mod_ok)),
                ("initrd_present", Value::Bool(initrd_ok)),
                ("kernel_info", k),
            ]))
        }
        ("GET", "/api/v1/system/kernel/list") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                ("op", Value::String("kernel_ctl".into())),
                ("action", Value::String("list".into())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r),
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/system/kernel/install") | ("POST", "/api/v1/system/kernel/remove") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let kv = b.get_str("kernel_version").unwrap_or("").trim().to_string();
            let act = if req.path.ends_with("/install") { "install" } else { "remove" };
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            match crate::ipc::call_agent_timeout(&pkg_sock, &obj(vec![
                ("op", Value::String("kernel_ctl".into())),
                ("action", Value::String(act.into())),
                ("kernel_version", Value::String(kv.clone())),
                ("correlation_id", Value::String(cid.into())),
            ]), 180) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "kernel_ctl", &kv, "ok", act);
                    ("200 OK", r)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("GET", "/api/v1/system/apt/inventory") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let q = Some(req.query.as_str()).and_then(|qs| qs.split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == "q").map(|(_, v)| v.to_string()))).unwrap_or_default();
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() { return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))])); }
            match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                ("op", Value::String("apt_ctl".into())),
                ("action", Value::String("inventory".into())),
                ("query", Value::String(q)),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r),
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("GET", "/api/v1/system/apt/depends") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let pkg = Some(req.query.as_str()).and_then(|qs| qs.split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == "package").map(|(_, v)| v.to_string()))).unwrap_or_default();
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() { return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))])); }
            match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                ("op", Value::String("apt_ctl".into())),
                ("action", Value::String("depends".into())),
                ("package", Value::String(pkg)),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r),
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("GET", "/api/v1/system/apt/changelog") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let pkg = Some(req.query.as_str()).and_then(|qs| qs.split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == "package").map(|(_, v)| v.to_string()))).unwrap_or_default();
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() { return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))])); }
            match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                ("op", Value::String("apt_ctl".into())),
                ("action", Value::String("changelog".into())),
                ("package", Value::String(pkg)),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r),
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/system/repos/test") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() { return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let file = b.get_str("file").unwrap_or("").to_string();
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() { return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))])); }
            match crate::ipc::call_agent_timeout(&pkg_sock, &obj(vec![
                ("op", Value::String("repo_ctl".into())),
                ("action", Value::String("test".into())),
                ("file", Value::String(file.clone())),
                ("correlation_id", Value::String(cid.into())),
            ]), 60) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "repo_test", &file, "ok", "tested");
                    ("200 OK", r)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/system/kernel/reboot") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() { return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))])); }
            let mins = parse_body_json(req).ok().and_then(|b| b.get_u64("minutes")).unwrap_or(1);
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() { return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))])); }
            match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                ("op", Value::String("kernel_ctl".into())),
                ("action", Value::String("schedule_reboot".into())),
                ("kernel_version", Value::String(mins.to_string())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r),
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("GET", "/api/v1/system/apt/upgradable") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                ("op", Value::String("apt_ctl".into())),
                ("action", Value::String("upgradable".into())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r),
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("GET", "/api/v1/system/apt/history") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                ("op", Value::String("apt_ctl".into())),
                ("action", Value::String("history".into())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r),
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("GET", "/api/v1/system/apt/search") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let q = Some(req.query.as_str()).and_then(|qs| {
                qs.split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == "q").map(|(_, v)| v.to_string()))
            }).unwrap_or_default();
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                ("op", Value::String("apt_ctl".into())),
                ("action", Value::String("search".into())),
                ("query", Value::String(q)),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r),
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/system/apt/refresh") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            let mode = parse_body_json(req).ok().and_then(|b| b.get_str("mode").map(str::to_owned)).unwrap_or_else(|| "standard".into());
            match crate::ipc::call_agent_timeout(&pkg_sock, &obj(vec![
                ("op", Value::String("apt_ctl".into())),
                ("action", Value::String("refresh".into())),
                ("mode", Value::String(mode)),
                ("correlation_id", Value::String(cid.into())),
            ]), 120) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "apt_refresh", "apt", "ok", "refreshed");
                    ("200 OK", r)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/system/apt/hold") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let pkg = b.get_str("package").unwrap_or("").trim().to_string();
            let act = if b.get_bool("hold").unwrap_or(true) { "hold" } else { "unhold" };
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                ("op", Value::String("apt_ctl".into())),
                ("action", Value::String(act.into())),
                ("package", Value::String(pkg.clone())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "apt_hold", &pkg, "ok", act);
                    ("200 OK", r)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/system/apt/simulate") | ("POST", "/api/v1/system/apt/upgrade") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let mode = b.get_str("mode").unwrap_or("standard").trim().to_string();
            let download_only = b.get_bool("download_only").unwrap_or(false);
            let act = if req.path.ends_with("/simulate") {
                "simulate_mode"
            } else if download_only {
                "download_only"
            } else {
                "upgrade_mode"
            };
            let pkgs = b.get("packages").cloned().unwrap_or(Value::Array(vec![]));
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            match crate::ipc::call_agent_timeout(&pkg_sock, &obj(vec![
                ("op", Value::String("apt_ctl".into())),
                ("action", Value::String(act.into())),
                ("mode", Value::String(mode.clone())),
                ("packages", pkgs),
                ("correlation_id", Value::String(cid.into())),
            ]), 240) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "apt_upgrade", &mode, "ok", act);
                    ("200 OK", r)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("GET", "/api/v1/system/repos") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            match crate::ipc::call_agent(&pkg_sock, &obj(vec![
                ("op", Value::String("repo_ctl".into())),
                ("action", Value::String("list".into())),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r),
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/system/repos/toggle") | ("POST", "/api/v1/system/repos/add") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() {
                return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))]));
            }
            let Ok(b) = parse_body_json(req) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))]));
            };
            let act = if req.path.ends_with("/toggle") { "toggle" } else { "add" };
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            if !pkg_sock.exists() {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("aegis-pkg daemon unavailable".into()))]));
            }
            let mut req_obj = b.as_object().cloned().unwrap_or_default();
            req_obj.insert("op".into(), Value::String("repo_ctl".into()));
            req_obj.insert("action".into(), Value::String(act.into()));
            req_obj.insert("correlation_id".into(), Value::String(cid.into()));
            match crate::ipc::call_agent(&pkg_sock, &Value::Object(req_obj)) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "repo_ctl", act, "ok", "updated");
                    ("200 OK", r)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("GET", "/api/v1/system/hardware") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::sys_manager::hardware_info_json())
        }
        ("GET", "/api/v1/system/services") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::sys_manager::services_status_json())
        }
        ("GET", "/api/v1/system/tasks") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let mut res = crate::sys_manager::list_tasks(std::path::Path::new(crate::sys_manager::DEFAULT_TASKS_PATH));
            if let Value::Object(ref mut m) = res {
                m.insert("systemd_timers".into(), Value::Array(crate::asce::collect_timers()));
            }
            ("200 OK", res)
        }
        ("POST", "/api/v1/system/tasks") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let name = b.get_str("name").unwrap_or("Maintenance task");
            let cat = b.get_str("category").unwrap_or("integrity_check");
            let run_now = b.get_bool("run_now").unwrap_or(true);
            let tpath = std::path::Path::new(crate::sys_manager::DEFAULT_TASKS_PATH);
            match crate::sys_manager::enqueue_task(tpath, name, cat, &sess.username) {
                Ok(mut t) => {
                    if run_now {
                        if let Some(tid) = t.get_str("id").map(str::to_string) {
                            if let Ok(done) = crate::sys_manager::execute_task(tpath, &tid) {
                                t = done;
                            }
                        }
                    }
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "task_enqueue", cat, "ok", name);
                    ("201 Created", t)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/system/tasks/run") | ("POST", "/api/v1/system/tasks/retry") | ("POST", "/api/v1/system/tasks/cancel") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let id = b.get_str("id").unwrap_or("");
            let tpath = std::path::Path::new(crate::sys_manager::DEFAULT_TASKS_PATH);
            let res = if req.path.ends_with("/cancel") {
                crate::sys_manager::cancel_task(tpath, id, &sess.username)
            } else if req.path.ends_with("/retry") {
                crate::sys_manager::retry_task(tpath, id, &sess.username)
            } else {
                crate::sys_manager::execute_task(tpath, id)
            };
            match res {
                Ok(t) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "task_control", id, "ok", &req.path);
                    ("200 OK", t)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/tools/trace") => {
            if let Err(e) = require_auth(st, req, true) { return e; }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let src = b.get_str("src").unwrap_or("");
            let dst = b.get_str("dst").unwrap_or("");
            let proto = b.get_str("protocol").unwrap_or("tcp");
            let port = b.get_u64("port").unwrap_or(0);
            let iface = b.get_str("interface").unwrap_or("");
            let (Ok(src_ip), Ok(dst_ip)) = (src.parse::<std::net::IpAddr>(), dst.parse::<std::net::IpAddr>()) else {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid source or destination address".into()))]));
            };
            if src_ip.is_ipv4() != dst_ip.is_ipv4() || !matches!(proto, "tcp" | "udp" | "icmp") ||
                (proto != "icmp" && !(1..=65535).contains(&port)) ||
                !discover_interfaces().iter().any(|d| d.name == iface) {
                return ("400 Bad Request", obj(vec![("error", Value::String("invalid address family, protocol, port or ingress interface".into()))]));
            }
            // Read-only observation. A routing lookup does not prove a firewall verdict.
            let family = if src_ip.is_ipv4() { "-4" } else { "-6" };
            let ipproto = if proto == "icmp" && src_ip.is_ipv6() { "ipv6-icmp" } else { proto };
            let port_str = port.to_string();
            let mut args = vec![family, "-j", "route", "get", dst, "from", src, "iif", iface, "ipproto", ipproto];
            if proto != "icmp" { args.extend(["dport", &port_str]); }
            let lookup = std::process::Command::new("/usr/sbin/ip").args(&args).output();
            let (route_result, route_detail) = match lookup {
                Ok(o) if o.status.success() => ("lookup_ok", String::from_utf8_lossy(&o.stdout).chars().take(2048).collect::<String>()),
                Ok(o) => ("lookup_failed", String::from_utf8_lossy(&o.stderr).chars().take(512).collect::<String>()),
                Err(e) => ("unavailable", e.to_string()),
            };
            let mut matching = Vec::new();
            let mut conntrack_available = false;
            if let Some(ref sock) = st.fw_socket {
                if let Ok(r) = crate::ipc::call_agent(sock, &obj(vec![
                    ("op", Value::String("asce_conntrack_list".into())),
                    ("filter", Value::String(src.into())),
                    ("limit", Value::Number(200.0)),
                    ("correlation_id", Value::String(cid.into())),
                ])) {
                    let d = r.get("data").unwrap_or(&r);
                    if let Some(rows) = d.get("connections").and_then(|v| v.as_array()) {
                        conntrack_available = true;
                        for row in rows {
                            let same_ip = |k: &str, ip: std::net::IpAddr| row.get_str(k).and_then(|v| v.parse::<std::net::IpAddr>().ok()) == Some(ip);
                            let row_protocol = row.get_str("proto").unwrap_or("");
                            if same_ip("src", src_ip) && same_ip("dst", dst_ip) &&
                                (row_protocol == proto || (proto == "icmp" && row_protocol == "icmpv6")) &&
                                (proto == "icmp" || row.get_str("dport").and_then(|p| p.parse::<u64>().ok()) == Some(port)) {
                                matching.push(row.clone());
                            }
                        }
                    }
                }
            }
            let ad = crate::active_defense::ActiveDefenseState::load_from(std::path::Path::new(crate::active_defense::DEFAULT_STATE_PATH));
            let listed = ad.blacklist.iter().any(|x| x.ip == src);
            let stage = |n: u64, name: &str, result: &str, detail: String| obj(vec![
                ("stage", Value::Number(n as f64)), ("name", Value::String(name.into())),
                ("result", Value::String(result.into())), ("detail", Value::String(detail)),
            ]);
            let stages = vec![
                stage(1, "Kernel ingress interface", "present", iface.into()),
                stage(2, "Kernel route lookup", route_result, route_detail),
                stage(3, "Conntrack observation", if !conntrack_available { "unavailable" } else if matching.is_empty() { "not_observed" } else { "observed" }, format!("{} matching flow(s) in bounded snapshot", matching.len())),
                stage(4, "Active Defense configuration", if listed { "listed" } else { "not_listed" }, "Configuration only; packet verdict not proven".into()),
                stage(5, "Firewall / NAT / IDS packet verdict", "not_determined", "This read-only inspection does not inject packets or enable nftables tracing".into()),
            ];
            ("200 OK", obj(vec![
                ("mode", Value::String("kernel_route_and_conntrack_observation".into())),
                ("src", Value::String(src.into())), ("dst", Value::String(dst.into())),
                ("port", Value::Number(port as f64)), ("protocol", Value::String(proto.into())),
                ("verdict", Value::String("NOT_DETERMINED".into())),
                ("conntrack_available", Value::Bool(conntrack_available)),
                ("matching_connections", Value::Array(matching)),
                ("stages", Value::Array(stages)),
            ]))
        }

        // ---- Phase 17.3 Parity: Unified Service Framework & Core Network Services ----
        ("GET", "/api/v1/services/catalog") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::services::catalog_json())
        }
        ("GET", "/api/v1/services/dependencies") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::services::dependencies_json())
        }
        ("GET", "/api/v1/services/dhcpv4") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let mut v = crate::services::load_dhcpv4();
            let observed = crate::asce::collect_dhcp_runtime();
            let rendered = crate::services::render_dnsmasq_dhcp(&v);
            let obs_leases = observed.get("leases").cloned().unwrap_or(Value::Array(Vec::new()));
            let applied = observed.get_str("config_file").filter(|p| !p.is_empty())
                .and_then(|p| std::fs::read_to_string(p).ok()).map(|s| s==rendered).unwrap_or(false)
                && observed.get_bool("running")==v.get_bool("enabled");
            if let Value::Object(ref mut m) = v {
                m.insert("leases".into(), obs_leases);
                m.insert("configuration_applied".into(), Value::Bool(applied));
                m.insert("interfaces".into(), Value::Array(crate::services::dhcp_interfaces()));
                m.insert("observed".into(), observed);
                m.insert("rendered_preview".into(), Value::String(rendered));
            }
            ("200 OK", v)
        }
        ("POST", "/api/v1/services/dhcpv4") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            match crate::services::save_dhcpv4(&b) {
                Ok(saved) => {
                    let rendered = crate::services::render_dnsmasq_dhcp(&saved);
                    let val = crate::services::validate_dnsmasq_cfg(&rendered);
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "dhcpv4_save", "dnsmasq", "ok", "saved DHCPv4 config");
                    let mut out = saved;
                    if let Value::Object(ref mut m) = out {
                        m.insert("validation".into(), val);
                        m.insert("rendered_preview".into(), Value::String(rendered));
                    }
                    ("200 OK", out)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/services/dhcpv4/validate") => {
            if let Err(e) = require_auth(st, req, true) { return e; }
            let cfg = crate::services::load_dhcpv4();
            let rendered = crate::services::render_dnsmasq_dhcp(&cfg);
            match crate::services::validate_dhcpv4_config(&cfg) {
                Ok(()) => ("200 OK", crate::services::validate_dnsmasq_cfg(&rendered)),
                Err(e) => ("200 OK", obj(vec![("valid", Value::Bool(false)), ("message", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/services/dhcpv6") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::services::load_dhcpv6_ra())
        }
        ("POST", "/api/v1/services/dhcpv6") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            match crate::services::save_dhcpv6_ra(&b) {
                Ok(saved) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "dhcpv6_ra_save", "radvd", "ok", "saved DHCPv6/RA config");
                    ("200 OK", saved)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/services/unbound") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let mut v = crate::services::load_unbound();
            let rendered = crate::services::render_unbound_conf(&v);
            if let Value::Object(ref mut m) = v {
                m.insert("rendered_preview".into(), Value::String(rendered));
            }
            ("200 OK", v)
        }
        ("POST", "/api/v1/services/unbound") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            match crate::services::save_unbound(&b) {
                Ok(saved) => {
                    let rendered = crate::services::render_unbound_conf(&saved);
                    let val = crate::services::validate_unbound_cfg(&rendered);
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "unbound_save", "unbound", "ok", "saved Unbound config");
                    let mut out = saved;
                    if let Value::Object(ref mut m) = out {
                        m.insert("validation".into(), val);
                        m.insert("rendered_preview".into(), Value::String(rendered));
                    }
                    ("200 OK", out)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/services/unbound/validate") => {
            if let Err(e) = require_auth(st, req, true) { return e; }
            let cfg = crate::services::load_unbound();
            let rendered = crate::services::render_unbound_conf(&cfg);
            ("200 OK", crate::services::validate_unbound_cfg(&rendered))
        }
        ("GET", "/api/v1/services/ntp") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let mut v = crate::services::load_ntp();
            let st_c = crate::services::chrony_status();
            if let Value::Object(ref mut m) = v { m.insert("runtime".into(), st_c); }
            ("200 OK", v)
        }
        ("POST", "/api/v1/services/ntp") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            match crate::services::save_ntp(&b) {
                Ok(saved) => { st.audit.record(cid, &sess.username, sess.role.as_str(), "ntp_save", "chrony", "ok", "saved NTP config"); ("200 OK", saved) }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/services/ddns") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let mut v = crate::services::load_ddns();
            let has_tok = st.store.get_secret("ddns_token").ok().flatten().is_some();
            if let Value::Object(ref mut m) = v { m.insert("token_configured".into(), Value::Bool(has_tok)); }
            ("200 OK", v)
        }
        ("POST", "/api/v1/services/ddns") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            if let Some(tok) = b.get_str("token").filter(|t| !t.trim().is_empty()) {
                let _ = st.store.set_secret("ddns_token", tok.trim());
            }
            match crate::services::save_ddns(&b) {
                Ok(saved) => { st.audit.record(cid, &sess.username, sess.role.as_str(), "ddns_save", "ddns", "ok", "saved DDNS config"); ("200 OK", saved) }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/services/wol") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let mac = b.get_str("mac").unwrap_or("");
            let bcast = b.get_str("broadcast").unwrap_or("10.120.1.255");
            match crate::services::send_wol(mac, bcast) {
                Ok(()) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "wol_send", mac, "ok", bcast);
                    ("200 OK", obj(vec![("sent", Value::Bool(true)), ("mac", Value::String(mac.into())), ("broadcast", Value::String(bcast.into()))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("GET", "/api/v1/services/apt") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            let sock_ref = if pkg_sock.exists() { Some(pkg_sock) } else { st.fw_socket.clone() };
            let Some(sock) = sock_ref else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged pkg-agent/fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(&sock, &obj(vec![("op", Value::String("apt_ctl".into())), ("action", Value::String("list".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => ("200 OK", r),
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/services/apt") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_manage_users() { return ("403 Forbidden", obj(vec![("error", Value::String("Administrator role required".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let pkg_sock = std::path::PathBuf::from("/run/aegis/pkg-agent.sock");
            let sock_ref = if pkg_sock.exists() { Some(pkg_sock) } else { st.fw_socket.clone() };
            let Some(sock) = sock_ref else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged pkg-agent/fw-agent socket unavailable".into()))]));
            };
            let action = b.get_str("action").unwrap_or("simulate").trim();
            let pkg = b.get_str("package").unwrap_or("").trim();
            match crate::ipc::call_agent_timeout(&sock, &obj(vec![
                ("op", Value::String("apt_ctl".into())),
                ("action", Value::String(action.into())),
                ("package", Value::String(pkg.into())),
                ("correlation_id", Value::String(cid.into())),
            ]), 90) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "apt_ctl", pkg, "ok", action);
                    ("200 OK", r)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/services/control") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let unit = b.get_str("unit").unwrap_or("").trim();
            let action = b.get_str("action").unwrap_or("status").trim();
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            let ipc_req = obj(vec![
                ("op", Value::String("service_ctl".into())),
                ("correlation_id", Value::String(cid.into())),
                ("unit", Value::String(unit.into())),
                ("action", Value::String(action.into())),
            ]);
            match crate::ipc::call_agent(sock, &ipc_req) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "service_control", unit, "ok", action);
                    ("200 OK", r.get("data").cloned().unwrap_or(r))
                }
                Err(e) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "service_control", unit, "error", &e);
                    ("400 Bad Request", obj(vec![("error", Value::String(e))]))
                }
            }
        }
        ("POST", "/api/v1/services/dhcpv4/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("service_apply_dhcpv4".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "dhcpv4_apply_ipc", "dnsmasq", "ok", "transactional apply");
                    ("200 OK", r.get("data").cloned().unwrap_or(r))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/services/unbound/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("service_apply_unbound".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "unbound_apply_ipc", "unbound", "ok", "transactional apply");
                    ("200 OK", r.get("data").cloned().unwrap_or(r))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/services/ntp/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("service_apply_ntp".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "ntp_apply_ipc", "chrony", "ok", "transactional apply");
                    ("200 OK", r.get("data").cloned().unwrap_or(r))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/omnidefense") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let od = crate::omnidefense::OmniDefenseState::load_from(std::path::Path::new(crate::omnidefense::DEFAULT_OMNI_PATH));
            ("200 OK", od.to_json())
        }
        ("GET", "/api/v1/omnidefense/integrity") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::omnidefense::integrity_check_json())
        }
        ("POST", "/api/v1/omnidefense/egress") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let target = b.get_str("target").unwrap_or("").trim();
            let p = std::path::Path::new(crate::omnidefense::DEFAULT_OMNI_PATH);
            let mut od = crate::omnidefense::OmniDefenseState::load_from(p);
            match od.add_egress_block(target) {
                Ok(norm) => {
                    let _ = od.save_to(p);
                    let sync_res = st.fw_socket.as_ref().and_then(|s| crate::ipc::call_agent(s, &obj(vec![("op", Value::String("egress_sync".into())), ("correlation_id", Value::String(cid.into()))])).ok());
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "egress_block", &norm, "ok", "added egress block");
                    ("200 OK", obj(vec![("blocked", Value::String(norm)), ("sync", sync_res.unwrap_or(Value::Null))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/omnidefense/egress/delete") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let target = b.get_str("target").unwrap_or("").trim();
            let p = std::path::Path::new(crate::omnidefense::DEFAULT_OMNI_PATH);
            let mut od = crate::omnidefense::OmniDefenseState::load_from(p);
            match od.remove_egress_block(target) {
                Ok(()) => {
                    let _ = od.save_to(p);
                    let sync_res = st.fw_socket.as_ref().and_then(|s| crate::ipc::call_agent(s, &obj(vec![("op", Value::String("egress_sync".into())), ("correlation_id", Value::String(cid.into()))])).ok());
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "egress_unblock", target, "ok", "removed egress block");
                    ("200 OK", obj(vec![("removed", Value::String(target.into())), ("sync", sync_res.unwrap_or(Value::Null))]))
                }
                Err(e) => ("404 Not Found", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/omnidefense/quarantine") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let ip = b.get_str("ip").unwrap_or("").trim();
            let reason = b.get_str("reason").unwrap_or("Manual containment").trim();
            let ttl = b.get_u64("ttl_secs").unwrap_or(1800);
            let p = std::path::Path::new(crate::omnidefense::DEFAULT_OMNI_PATH);
            let mut od = crate::omnidefense::OmniDefenseState::load_from(p);
            match od.quarantine_device(ip, reason, ttl, &sess.username) {
                Ok(norm) => {
                    let _ = od.save_to(p);
                    let sync_res = st.fw_socket.as_ref().and_then(|s| crate::ipc::call_agent(s, &obj(vec![("op", Value::String("egress_sync".into())), ("correlation_id", Value::String(cid.into()))])).ok());
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "device_quarantine", &norm, "ok", reason);
                    ("200 OK", obj(vec![("quarantined", Value::String(norm)), ("sync", sync_res.unwrap_or(Value::Null))]))
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/omnidefense/quarantine/release") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let ip = b.get_str("ip").unwrap_or("").trim();
            let p = std::path::Path::new(crate::omnidefense::DEFAULT_OMNI_PATH);
            let mut od = crate::omnidefense::OmniDefenseState::load_from(p);
            match od.release_device(ip) {
                Ok(()) => {
                    let _ = od.save_to(p);
                    let sync_res = st.fw_socket.as_ref().and_then(|s| crate::ipc::call_agent(s, &obj(vec![("op", Value::String("egress_sync".into())), ("correlation_id", Value::String(cid.into()))])).ok());
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "device_release", ip, "ok", "released from quarantine");
                    ("200 OK", obj(vec![("released", Value::String(ip.into())), ("sync", sync_res.unwrap_or(Value::Null))]))
                }
                Err(e) => ("404 Not Found", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/omnidefense/challenge/issue") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let p = std::path::Path::new(crate::omnidefense::DEFAULT_OMNI_PATH);
            let mut od = crate::omnidefense::OmniDefenseState::load_from(p);
            match od.issue_challenge(120) {
                Ok(ch) => {
                    let _ = od.save_to(p);
                    // Also keep active challenge in-memory map? NOTE: challenges are persisted? Wait — let's persist in memory!
                    ("200 OK", ch)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/omnidefense/challenge/verify") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let id = b.get_str("challenge_id").unwrap_or("").trim();
            let ans = b.get_str("answer").unwrap_or("").trim();
            let p = std::path::Path::new(crate::omnidefense::DEFAULT_OMNI_PATH);
            let mut od = crate::omnidefense::OmniDefenseState::load_from(p);
            match od.verify_challenge(id, ans) {
                Ok(r) => { let _ = od.save_to(p); ("200 OK", r) }
                Err(e) => { let _ = od.save_to(p); ("400 Bad Request", obj(vec![("error", Value::String(e))])) }
            }
        }
        ("POST", "/api/v1/omnidefense/sync") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("egress_sync".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => ("200 OK", r.get("data").cloned().unwrap_or(r)),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        ("GET", "/api/v1/defense-fabric") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let df = crate::defense_fabric::DefenseFabricState::load_from(std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH));
            ("200 OK", df.to_json())
        }
        ("POST", "/api/v1/defense-fabric/enrollment/token") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let b = parse_body_json(req).unwrap_or_else(|_| obj(vec![]));
            let label = b.get_str("label").unwrap_or("lab-agent").trim();
            let ttl = b.get_u64("ttl_secs").unwrap_or(900);
            let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
            let mut df = crate::defense_fabric::DefenseFabricState::load_from(p);
            match df.issue_enrollment_token(ttl, label) {
                Ok(t) => { let _ = df.save_to(p); st.audit.record(cid, &sess.username, sess.role.as_str(), "df_enroll_token", label, "ok", "issued single-use token"); ("200 OK", t) }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/defense-fabric/agents/enroll") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let tok = b.get_str("token").unwrap_or("").trim();
            let host = b.get_str("hostname").unwrap_or("unknown").trim();
            let plat = b.get_str("platform").unwrap_or("debian-13").trim();
            let caps: Vec<String> = b.get("capabilities").and_then(|v| if let Value::Array(a) = v { Some(a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()) } else { None }).unwrap_or_default();
            let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
            let mut df = crate::defense_fabric::DefenseFabricState::load_from(p);
            match df.enroll_agent(tok, host, plat, &caps) {
                Ok(ag) => { let _ = df.save_to(p); st.audit.record(cid, &sess.username, sess.role.as_str(), "df_agent_enroll", host, "ok", "pending_approval"); ("200 OK", ag) }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/defense-fabric/agents/approve") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let aid = b.get_str("agent_id").unwrap_or("").trim();
            let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
            let mut df = crate::defense_fabric::DefenseFabricState::load_from(p);
            match df.approve_agent(aid) {
                Ok(ag) => { let _ = df.save_to(p); st.audit.record(cid, &sess.username, sess.role.as_str(), "df_agent_approve", aid, "ok", "approved"); ("200 OK", ag) }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/defense-fabric/agents/revoke") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let aid = b.get_str("agent_id").unwrap_or("").trim();
            let reason = b.get_str("reason").unwrap_or("Administrative revocation").trim();
            let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
            let mut df = crate::defense_fabric::DefenseFabricState::load_from(p);
            match df.revoke_agent(aid, reason) {
                Ok(()) => { let _ = df.save_to(p); st.audit.record(cid, &sess.username, sess.role.as_str(), "df_agent_revoke", aid, "ok", reason); ("200 OK", obj(vec![("revoked", Value::String(aid.into()))])) }
                Err(e) => ("404 Not Found", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/defense-fabric/discover") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
            let mut df = crate::defense_fabric::DefenseFabricState::load_from(p);
            let apps = crate::defense_fabric::discover_local_applications();
            let nginx = crate::defense_fabric::discover_nginx_sites();
            df.discovered_apps = apps.clone();
            df.last_discovery_at = Some(crate::auth::now_epoch());
            let _ = df.save_to(p);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "df_discover", "local", "ok", &format!("apps={}", apps.len()));
            ("200 OK", obj(vec![("applications", Value::Array(apps)), ("nginx", nginx)]))
        }
        ("GET", "/api/v1/defense-fabric/nginx/audit") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::defense_fabric::discover_nginx_sites())
        }
        ("POST", "/api/v1/defense-fabric/nginx/preview") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let b = parse_body_json(req).unwrap_or_else(|_| obj(vec![]));
            let rate = b.get_str("req_rate").unwrap_or("20r/s");
            let burst = b.get_u64("burst").unwrap_or(40) as u32;
            let body_mb = b.get_u64("max_body_mb").unwrap_or(16) as u32;
            let trust_cf = b.get_bool("trust_cf_tunnel").unwrap_or(false);
            let dropin = crate::defense_fabric::render_nginx_shield_dropin(rate, burst, body_mb, trust_cf);
            ("200 OK", obj(vec![("target", Value::String("/etc/nginx/conf.d/aegis-shield.conf".into())), ("dropin", Value::String(dropin))]))
        }
        ("POST", "/api/v1/defense-fabric/policies") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let pid = b.get_str("policy_id").unwrap_or("").trim();
            let ver = b.get_u64("version").unwrap_or(1);
            let target = b.get_str("target").unwrap_or("").trim();
            let allow_from = b.get_str("allow_from").unwrap_or("nginx-proxy").trim();
            let allow_egress = b.get_str("allow_egress").unwrap_or("10.120.1.0/24").trim();
            let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
            let mut df = crate::defense_fabric::DefenseFabricState::load_from(p);
            match df.create_signed_policy(pid, ver, target, allow_from, allow_egress, 86400) {
                Ok(pol) => { let _ = df.save_to(p); st.audit.record(cid, &sess.username, sess.role.as_str(), "df_policy_create", pid, "ok", &format!("v{ver}")); ("200 OK", pol) }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/defense-fabric/baseline/create") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let b = parse_body_json(req).unwrap_or_else(|_| obj(vec![]));
            let dir = b.get_str("directory").unwrap_or("/etc/aegis").trim();
            if !matches!(dir, "/etc/aegis" | "/etc/nginx/conf.d" | "/etc/nginx/sites-enabled") {
                return ("400 Bad Request", obj(vec![("error", Value::String("directory not allowlisted for baseline".into()))]));
            }
            match crate::defense_fabric::create_baseline(std::path::Path::new(dir)) {
                Ok(bl) => {
                    let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
                    let mut df = crate::defense_fabric::DefenseFabricState::load_from(p);
                    df.baselines.retain(|x| x.get_str("directory") != Some(dir));
                    df.baselines.push(bl.clone());
                    let _ = df.save_to(p);
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "df_baseline_create", dir, "ok", "snapshot stored");
                    ("200 OK", bl)
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/defense-fabric/baseline/check") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let b = parse_body_json(req).unwrap_or_else(|_| obj(vec![]));
            let dir = b.get_str("directory").unwrap_or("/etc/aegis").trim();
            let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
            let df = crate::defense_fabric::DefenseFabricState::load_from(p);
            let Some(bl) = df.baselines.iter().find(|x| x.get_str("directory") == Some(dir)) else {
                return ("404 Not Found", obj(vec![("error", Value::String(format!("no baseline found for {dir}")))]));
            };
            ("200 OK", crate::defense_fabric::check_baseline_drift(bl))
        }
        ("POST", "/api/v1/defense-fabric/incidents/correlate") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let app = b.get_str("application").unwrap_or("nginx-proxy").trim();
            let waf = b.get_str("waf_event").unwrap_or("").trim();
            let rt = b.get_str("runtime_event").unwrap_or("").trim();
            let eg = b.get_str("egress_dst").unwrap_or("").trim();
            let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
            let mut df = crate::defense_fabric::DefenseFabricState::load_from(p);
            match df.correlate_incident(app, waf, rt, eg) {
                Ok(inc) => { let _ = df.save_to(p); st.audit.record(cid, &sess.username, sess.role.as_str(), "df_incident", app, "ok", inc.get_str("severity").unwrap_or("medium")); ("200 OK", inc) }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("POST", "/api/v1/defense-fabric/containment") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let target = b.get_str("target").unwrap_or("").trim();
            let scope = b.get_str("scope").unwrap_or("application").trim();
            let reason = b.get_str("reason").unwrap_or("Scoped containment").trim();
            let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
            let mut df = crate::defense_fabric::DefenseFabricState::load_from(p);
            match df.apply_containment(target, scope, reason, &sess.username) {
                Ok(c) => { let _ = df.save_to(p); st.audit.record(cid, &sess.username, sess.role.as_str(), "df_contain", target, "ok", scope); ("200 OK", c) }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/defense-fabric/containment/recover") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let cid_t = b.get_str("containment_id").unwrap_or("").trim();
            let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
            let mut df = crate::defense_fabric::DefenseFabricState::load_from(p);
            match df.recover_containment(cid_t, &sess.username) {
                Ok(()) => { let _ = df.save_to(p); st.audit.record(cid, &sess.username, sess.role.as_str(), "df_recover", cid_t, "ok", "recovered"); ("200 OK", obj(vec![("recovered", Value::String(cid_t.into()))])) }
                Err(e) => ("404 Not Found", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/defense-fabric/profile") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let prof = b.get_str("profile").unwrap_or("").trim();
            if !crate::defense_fabric::SECURITY_PROFILES.contains(&prof) {
                return ("400 Bad Request", obj(vec![("error", Value::String("unsupported security profile".into()))]));
            }
            let p = std::path::Path::new(crate::defense_fabric::DEFAULT_FABRIC_PATH);
            let mut df = crate::defense_fabric::DefenseFabricState::load_from(p);
            df.active_profile = prof.into();
            let _ = df.save_to(p);
            st.audit.record(cid, &sess.username, sess.role.as_str(), "df_profile", prof, "ok", "updated profile");
            ("200 OK", obj(vec![("active_profile", Value::String(prof.into()))]))
        }

        ("GET", "/api/v1/dns-shield") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::dns_shield::overview_json())
        }
        ("POST", "/api/v1/dns-shield") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            match crate::dns_shield::save_config(&b) {
                Ok(saved) => { st.audit.record(cid, &sess.username, sess.role.as_str(), "dns_shield_save", "dns_shield", "ok", "saved config"); ("200 OK", saved) }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/dns-shield/test") => {
            if let Err(e) = require_auth(st, req, true) { return e; }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let dom = b.get_str("domain").unwrap_or("");
            ("200 OK", crate::dns_shield::test_live_resolution(&crate::dns_shield::load_config(), dom))
        }
        ("POST", "/api/v1/dns-shield/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Some(ref sock) = st.fw_socket else { return ("503 Service Unavailable", obj(vec![("error", Value::String("fw-agent unavailable".into()))])); };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("dns_shield_apply".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => ("200 OK", r.get("data").cloned().unwrap_or(r)),
                Err(e) => ("502 Bad Gateway", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/content-shield") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::content_shield::overview_json())
        }
        ("POST", "/api/v1/content-shield/profile") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let pid = b.get_str("profile").unwrap_or("balanced");
            match crate::content_shield::apply_profile(pid) {
                Ok(r) => {
                    let Some(sock)=st.fw_socket.as_ref() else { return ("503 Service Unavailable",obj(vec![("error",Value::String("profile saved; fw-agent unavailable".into()))])); };
                    match crate::ipc::call_agent(sock,&obj(vec![("op",Value::String("dns_shield_apply".into())),("correlation_id",Value::String(cid.into()))])) {
                        Ok(_) => {st.audit.record(cid,&sess.username,sess.role.as_str(),"content_shield_profile",pid,"ok","applied to active resolver");("200 OK",r)}
                        Err(e)=>("502 Bad Gateway",obj(vec![("error",Value::String(format!("profile saved; resolver apply failed: {e}")))])),
                    }
                }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/tunnel-guardian") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let dhcp_if = std::fs::read_to_string("/etc/dnsmasq.d/aegis-lab-lan.conf")
                .ok()
                .and_then(|s| s.lines().find_map(|ln| ln.trim().strip_prefix("interface=").map(|x| x.trim().to_string())))
                .unwrap_or_default();
            let ct = std::fs::read_to_string("/proc/net/nf_conntrack").ok();
            ("200 OK", crate::tunnel_guardian::overview_json(&dhcp_if, ct.as_deref()))
        }
        ("POST", "/api/v1/tunnel-guardian") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            match crate::tunnel_guardian::save_config(&b) {
                Ok(saved) => { st.audit.record(cid, &sess.username, sess.role.as_str(), "tunnel_guardian_save", "atg", "ok", "saved config"); ("200 OK", saved) }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/tunnel-guardian/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Some(ref sock) = st.fw_socket else { return ("503 Service Unavailable", obj(vec![("error", Value::String("fw-agent unavailable".into()))])); };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("tunnel_guardian_apply".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => ("200 OK", r.get("data").cloned().unwrap_or(r)),
                Err(e) => ("502 Bad Gateway", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/browser-shield") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::browser_shield::overview_json())
        }
        ("POST", "/api/v1/browser-shield/enroll") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            match crate::browser_shield::enroll_device(b.get_str("label").unwrap_or("Browser"), b.get_str("browser").unwrap_or("Chrome / Edge (MV3)")) {
                Ok(r) => ("201 Created", r),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/browser-shield/revoke") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            match crate::browser_shield::revoke_device(b.get_str("id").unwrap_or("")) {
                Ok(r) => ("200 OK", r),
                Err(e) => ("404 Not Found", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/asce/dns") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::asce::collect_dns_path())
        }
        ("GET", "/api/v1/logs") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let qs = req.query.as_str();
            let mut unit = String::from("all");
            let mut sev = String::from("ALL");
            let mut filter = String::new();
            let mut limit = 120usize;
            for kv in qs.split('&') {
                if let Some((k, v)) = kv.split_once('=') {
                    let dec = v.replace("%20", " ").replace("%3A", ":").replace("%2F", "/");
                    match k {
                        "unit" => unit = dec,
                        "severity" => sev = dec,
                        "q" => filter = dec,
                        "limit" => limit = dec.parse().unwrap_or(120),
                        _ => {}
                    }
                }
            }
            ("200 OK", crate::logs::query_journal(&unit, &filter, &sev, limit))
        }
        ("GET", "/api/v1/asce/snapshot") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let nft_sum = st.fw_socket.as_ref().and_then(|sock| {
                crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("asce_nft_snapshot".into())), ("correlation_id", Value::String(cid.into()))]))
                    .ok()
                    .and_then(|r| r.get("data").cloned())
            });
            ("200 OK", crate::asce::runtime_snapshot(nft_sum))
        }
        ("GET", "/api/v1/asce/reconcile") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::asce::reconcile_status())
        }
        ("POST", "/api/v1/asce/import/preview") => {
            if let Err(e) = require_auth(st, req, true) { return e; }
            ("200 OK", crate::asce::import_preview())
        }
        ("POST", "/api/v1/asce/import/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            match crate::asce::import_apply() {
                Ok(r) => {
                    st.audit.record(cid, &sess.username, sess.role.as_str(), "asce_import_apply", "system", "ok", "imported live Debian config");
                    ("200 OK", r)
                }
                Err(e) => classify_pkg_err(&e),
            }
        }
        ("GET", "/api/v1/asce/devices") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::asce::collect_devices())
        }
        ("GET", "/api/v1/asce/connections") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("fw-agent unavailable".into()))]));
            };
            let qs = req.query.as_str();
            let mut filter = String::new();
            let mut limit = 100u64;
            for kv in qs.split('&') {
                if let Some((k, v)) = kv.split_once('=') {
                    if k == "q" { filter = v.replace("%20", " ").replace("%3A", ":").replace("%3a", ":"); }
                    else if k == "limit" { limit = v.parse().unwrap_or(100); }
                }
            }
            match crate::ipc::call_agent(sock, &obj(vec![
                ("op", Value::String("asce_conntrack_list".into())),
                ("filter", Value::String(filter)),
                ("limit", Value::Number(limit as f64)),
                ("correlation_id", Value::String(cid.into())),
            ])) {
                Ok(r) => ("200 OK", r.get("data").cloned().unwrap_or(r)),
                Err(e) => ("502 Bad Gateway", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/asce/nftables") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("fw-agent unavailable".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("asce_nft_snapshot".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => ("200 OK", r.get("data").cloned().unwrap_or(r)),
                Err(e) => ("502 Bad Gateway", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/lab/monitor") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::lab_monitor::overview_json())
        }
        ("POST", "/api/v1/lab/token") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            match crate::lab_monitor::rotate_ingest_token() {
                Ok(r) => ("200 OK", r),
                Err(e) => classify_pkg_err(&e), 
            }
        }
        ("GET", "/api/v1/diagnostics/overview") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            let mut ov = crate::diagnostics::overview_json();
            if ov.get("conntrack_count").map(|v| matches!(v, Value::Null)).unwrap_or(true) {
                let mut resolved = None;
                if let Some(ref sock) = st.fw_socket {
                    if let Ok(r) = crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("asce_conntrack_list".into())), ("limit", Value::Number(1.0)), ("correlation_id", Value::String(cid.into()))])) {
                        resolved = r.get("data").and_then(|d| d.get_u64("total_matching"));
                    }
                }
                if let Value::Object(ref mut m) = ov {
                    m.insert("conntrack_count".into(), Value::Number(resolved.unwrap_or(0) as f64));
                }
            }
            ("200 OK", ov)
        }
        ("POST", "/api/v1/diagnostics/ping") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let target = b.get_str("target").unwrap_or("").trim();
            let count = b.get_u64("count").unwrap_or(3) as u32;
            let ipv6 = b.get_bool("ipv6").unwrap_or(false);
            ensure_ping_installed(cid);
            if let Some(ref sock) = st.fw_socket {
                if let Ok(r) = crate::ipc::call_agent(sock, &obj(vec![
                    ("op", Value::String("diag_ping".into())),
                    ("target", Value::String(target.into())),
                    ("count", Value::Number(count as f64)),
                    ("ipv6", Value::Bool(ipv6)),
                    ("correlation_id", Value::String(cid.into())),
                ])) {
                    if r.get_bool("ok") == Some(true) {
                        if let Some(data) = r.get("data").cloned() {
                            st.audit.record(cid, &sess.username, sess.role.as_str(), "diag_ping", target, "ok", "privileged ping");
                            return ("200 OK", data);
                        }
                    } else if let Some(err) = r.get_str("error") {
                        return ("400 Bad Request", obj(vec![("error", Value::String(err.into()))]));
                    }
                }
            }
            match crate::diagnostics::run_ping(target, count, ipv6) {
                Ok(r) => { st.audit.record(cid, &sess.username, sess.role.as_str(), "diag_ping", target, "ok", "bounded ping"); ("200 OK", r) }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/diagnostics/dig") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let domain = b.get_str("domain").unwrap_or("").trim();
            let rtype = b.get_str("type").unwrap_or("A");
            let server = b.get_str("server");
            let dnssec = b.get_bool("dnssec").unwrap_or(false);
            match crate::diagnostics::run_dig(domain, rtype, server, dnssec) {
                Ok(r) => { st.audit.record(cid, &sess.username, sess.role.as_str(), "diag_dig", domain, "ok", rtype); ("200 OK", r) }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/diagnostics/route-get") => {
            if let Err(e) = require_auth(st, req, true) { return e; }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let target = b.get_str("target").unwrap_or("").trim();
            match crate::diagnostics::run_route_get(target) {
                Ok(r) => ("200 OK", r),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("POST", "/api/v1/diagnostics/tcp-check") => {
            if let Err(e) = require_auth(st, req, true) { return e; }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let target = b.get_str("target").unwrap_or("").trim();
            let port = b.get_u64("port").unwrap_or(443) as u16;
            match crate::diagnostics::run_tcp_check(target, port) {
                Ok(r) => ("200 OK", r),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/diagnostics/validators") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            if let Some(ref sock) = st.fw_socket {
                if let Ok(r) = crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("diag_validators".into())), ("correlation_id", Value::String(cid.into()))])) {
                    return ("200 OK", r.get("data").cloned().unwrap_or(r));
                }
            }
            ("200 OK", crate::diagnostics::run_native_validators())
        }
        ("POST", "/api/v1/diagnostics/capture") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let iface = b.get_str("interface").unwrap_or("lo").trim();
            let count = b.get_u64("count").unwrap_or(10) as u32;
            let proto = b.get_str("proto").unwrap_or("");
            let port = b.get_u64("port").unwrap_or(0);
            if let Some(ref sock) = st.fw_socket {
                let mut fields = vec![
                    ("op", Value::String("diag_capture".into())),
                    ("correlation_id", Value::String(cid.into())),
                    ("interface", Value::String(iface.into())),
                    ("count", Value::Number(count as f64)),
                ];
                if !proto.is_empty() { fields.push(("proto", Value::String(proto.into()))); }
                if port > 0 { fields.push(("port", Value::Number(port as f64))); }
                match crate::ipc::call_agent(sock, &obj(fields)) {
                    Ok(r) => { st.audit.record(cid, &sess.username, sess.role.as_str(), "diag_capture_ipc", iface, "ok", "bounded tcpdump"); ("200 OK", r.get("data").cloned().unwrap_or(r)) }
                    Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
                }
            } else {
                ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]))
            }
        }

        ("POST", "/api/v1/services/dhcpv6/apply") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            match crate::ipc::call_agent(sock, &obj(vec![("op", Value::String("service_apply_radvd".into())), ("correlation_id", Value::String(cid.into()))])) {
                Ok(r) => { st.audit.record(cid, &sess.username, sess.role.as_str(), "radvd_apply_ipc", "radvd", "ok", "transactional apply"); ("200 OK", r.get("data").cloned().unwrap_or(r)) }
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }
        ("GET", "/api/v1/diagnostics/captures") => {
            if let Err(e) = require_auth(st, req, false) { return e; }
            ("200 OK", crate::diagnostics::list_captures_json())
        }
        ("POST", "/api/v1/diagnostics/pcap") => {
            let sess = match require_auth(st, req, true) { Ok(s) => s, Err(e) => return e };
            if !sess.role.can_write_firewall() { return ("403 Forbidden", obj(vec![("error", Value::String("insufficient role".into()))])); }
            let Ok(b) = parse_body_json(req) else { return ("400 Bad Request", obj(vec![("error", Value::String("invalid JSON".into()))])); };
            let iface = b.get_str("interface").unwrap_or("lo").trim();
            let count = b.get_u64("count").unwrap_or(10) as u32;
            let proto = b.get_str("proto").unwrap_or("");
            let port = b.get_u64("port").unwrap_or(0);
            let Some(ref sock) = st.fw_socket else {
                return ("503 Service Unavailable", obj(vec![("error", Value::String("privileged fw-agent socket unavailable".into()))]));
            };
            let mut fields = vec![
                ("op", Value::String("diag_pcap_capture".into())),
                ("correlation_id", Value::String(cid.into())),
                ("interface", Value::String(iface.into())),
                ("count", Value::Number(count as f64)),
            ];
            if !proto.is_empty() { fields.push(("proto", Value::String(proto.into()))); }
            if port > 0 { fields.push(("port", Value::Number(port as f64))); }
            match crate::ipc::call_agent(sock, &obj(fields)) {
                Ok(r) => ("200 OK", r.get("data").cloned().unwrap_or(r)),
                Err(e) => ("400 Bad Request", obj(vec![("error", Value::String(e))])),
            }
        }

        _ => ("404 Not Found", obj(vec![("error", Value::String("not found".into()))])),
    }
}

fn session_payload(st: &AppState, sess: crate::auth::Session) -> Value {
    let pol = st.auth.get_session_policy();
    let now = crate::auth::now_epoch();
    obj(vec![
        ("token", Value::String(sess.token)),
        ("session_id", Value::String(sess.session_id)),
        ("csrf_token", Value::String(sess.csrf)),
        ("username", Value::String(sess.username)),
        ("role", Value::String(sess.role.as_str().into())),
        ("expires_at", Value::Number(sess.expires_at as f64)),
        ("idle_expires_at", Value::Number(sess.idle_expires_at as f64)),
        ("warning_secs", Value::Number(pol.warning_secs as f64)),
        ("server_time", Value::Number(now as f64)),
    ])
}

fn download_search_dirs() -> [&'static str; 3] {
    [
        "/var/lib/aegis/downloads",
        "/opt/projects/aegis/dist",
        "/opt/projects/aegis/clients/aegis-connect",
    ]
}

fn resolve_download_artifact(name: &str) -> Option<std::path::PathBuf> {
    if !(name.starts_with("aegis-connect") || name == "install-linux.sh" || name == "uninstall-linux.sh") {
        return None;
    }
    for dir in download_search_dirs() {
        let p = std::path::Path::new(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn list_download_artifacts() -> Value {
    let mut seen = std::collections::BTreeSet::new();
    let mut items = Vec::new();
    for dir in download_search_dirs() {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for ent in entries.flatten() {
            let p = ent.path();
            if !p.is_file() { continue; }
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else { continue };
            if !(name.starts_with("aegis-connect") && name.ends_with(".deb") || name == "install-linux.sh" || name == "uninstall-linux.sh") {
                continue;
            }
            if !seen.insert(name.to_string()) { continue; }
            let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            let sha = crate::signing::sha256_file(&p).unwrap_or_default();
            let platform = if name.ends_with(".deb") { "Debian / Ubuntu (amd64)" } else { "Linux (sh)" };
            items.push(obj(vec![
                ("filename", Value::String(name.into())),
                ("platform", Value::String(platform.into())),
                ("size_bytes", Value::Number(size as f64)),
                ("sha256", Value::String(sha)),
                ("download_url", Value::String(format!("/api/v1/downloads/{name}"))),
            ]));
        }
    }
    items.sort_by(|a, b| a.get_str("filename").unwrap_or("").cmp(b.get_str("filename").unwrap_or("")));
    obj(vec![("total", Value::Number(items.len() as f64)), ("artifacts", Value::Array(items))])
}


#[cfg(test)]
mod request_query_tests {
    use super::*;
    #[test]
    fn request_path_and_query_are_preserved_separately() {
        let r = parse_http(b"GET /api/v1/avi/findings?page=2&limit=10 HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        assert_eq!(r.path, "/api/v1/avi/findings");
        assert_eq!(r.query, "page=2&limit=10");
        let r = parse_http(b"GET /api/v1/system/apt/inventory HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        assert!(r.query.is_empty());
    }
}
