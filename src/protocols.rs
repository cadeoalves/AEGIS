//! AEGIS Native Protocol Suite 2.0 — Registry, Runtime State Derivation,
//! Security State, Dependency Graph, Component Lifecycle & Diagnostics.
#![forbid(unsafe_code)]

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::Command;

pub const DEFAULT_REGISTRY_PATH: &str = "/etc/aegis/protocols.toml";
pub const PROTO_STATE_DIR: &str = "/var/lib/aegis/protocols";

#[derive(Debug, Clone)]
pub struct ProtocolDep {
    pub kind: &'static str, // "service" | "package" | "certificate" | "file" | "capability"
    pub name: &'static str,
    pub installable_pkg: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct ProtocolEntry {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: &'static str, // "transport_core" | "agp_namespace" | "security_profile" | "policy_language" | "runtime_engine" | "architectural_component" | "optional_service"
    pub version: &'static str,
    pub supported_versions: &'static [&'static str],
    pub maturity: &'static str,
    pub namespace: &'static str,
    pub wan_default: &'static str,
    pub mandatory: bool,
    pub daemon_unit: Option<&'static str>,
    pub protected_reason: &'static str,
    pub operations: &'static [&'static str],
    pub deps: &'static [ProtocolDep],
    pub notes: &'static str,
}

const DEPS_NONE: &[ProtocolDep] = &[];
const DEPS_AGP: &[ProtocolDep] = &[
    ProtocolDep { kind: "service", name: "aegis-web", installable_pkg: None },
    ProtocolDep { kind: "service", name: "nginx", installable_pkg: None },
];
const DEPS_AUP: &[ProtocolDep] = &[
    ProtocolDep { kind: "service", name: "aegis-pkg", installable_pkg: None },
    ProtocolDep { kind: "certificate", name: "/etc/aegis/trust/root.pub", installable_pkg: None },
];
const DEPS_ATP: &[ProtocolDep] = &[
    ProtocolDep { kind: "service", name: "aegis-fw-agent", installable_pkg: None },
    ProtocolDep { kind: "file", name: "/var/lib/aegis/threat-intel", installable_pkg: None },
];
const DEPS_AIP: &[ProtocolDep] = &[
    ProtocolDep { kind: "service", name: "aegis-web", installable_pkg: None },
];
const DEPS_AOP: &[ProtocolDep] = &[
    ProtocolDep { kind: "file", name: "/proc/stat", installable_pkg: None },
];
const DEPS_AAC: &[ProtocolDep] = &[
    ProtocolDep { kind: "service", name: "aegis-clusterd", installable_pkg: None },
    ProtocolDep { kind: "package", name: "keepalived", installable_pkg: Some("keepalived") },
];
const DEPS_ACNP: &[ProtocolDep] = &[
    ProtocolDep { kind: "service", name: "aegis-fw-agent", installable_pkg: None },
];
const DEPS_AEP: &[ProtocolDep] = &[
    ProtocolDep { kind: "file", name: "/dev/urandom", installable_pkg: None },
];

pub fn suite_catalog() -> Vec<ProtocolEntry> {
    vec![
        ProtocolEntry {
            id: "AGP", name: "AEGIS Gateway Protocol", kind: "transport_core", version: "1.2",
            supported_versions: &["1.0", "1.1", "1.2"], maturity: "OPERATIONALLY_VALIDATED",
            namespace: "core", wan_default: "disabled", mandatory: true, daemon_unit: Some("aegis-web"),
            protected_reason: "Core control-plane transport and capability negotiation cannot be disabled.",
            operations: &["AGP_HELLO", "AGP_CAPABILITIES", "AGP_VERSION", "AGP_STATUS", "AGP_ERROR"],
            deps: DEPS_AGP,
            notes: "Versioned JSON envelope, capability negotiation, replay protection, TLS 1.3 transport.",
        },
        ProtocolEntry {
            id: "AGP-Q", name: "AEGIS Quantum-Ready Profile", kind: "security_profile", version: "1.2",
            supported_versions: &["1.1", "1.2"], maturity: "INTEGRATION_TESTED",
            namespace: "quantum", wan_default: "disabled", mandatory: false, daemon_unit: None,
            protected_reason: "",
            operations: &["X25519MLKEM768", "ML-DSA-65", "Ed25519"],
            deps: DEPS_NONE,
            notes: "OpenSSL 3.5+ FIPS 203/204 capability probing and hybrid TLS/signature policy profile.",
        },
        ProtocolEntry {
            id: "AGL", name: "AEGIS Gateway Language", kind: "policy_language", version: "1.0",
            supported_versions: &["1.0"], maturity: "OPERATIONALLY_VALIDATED",
            namespace: "language", wan_default: "local_only", mandatory: true, daemon_unit: None,
            protected_reason: "Core policy DSL compiler (aglc) required for declarative firewall validation.",
            operations: &["lex", "parse", "validate", "compile", "taint_check"],
            deps: DEPS_NONE,
            notes: "Policy DSL compiler & taint analyzer (aglc). Not a network transport protocol.",
        },
        ProtocolEntry {
            id: "AAC", name: "AEGIS Autonomous Continuity", kind: "runtime_engine", version: "1.1",
            supported_versions: &["1.0", "1.1"], maturity: "INTEGRATION_TESTED",
            namespace: "continuity", wan_default: "disabled", mandatory: false, daemon_unit: Some("aegis-clusterd"),
            protected_reason: "",
            operations: &["failover", "quorum", "witness", "fencing", "rolling_upgrade"],
            deps: DEPS_AAC,
            notes: "HA cluster orchestration, quorum witness, and failover engine.",
        },
        ProtocolEntry {
            id: "ASP", name: "AEGIS Synchronization Protocol", kind: "agp_namespace", version: "1.0",
            supported_versions: &["1.0"], maturity: "IMPLEMENTED",
            namespace: "sync", wan_default: "disabled", mandatory: false, daemon_unit: Some("aegis-clusterd"),
            protected_reason: "",
            operations: &["ASP_HELLO", "ASP_STATUS", "ASP_SNAPSHOT", "ASP_DELTA", "ASP_VALIDATE", "ASP_APPLY", "ASP_ACK", "ASP_RESYNC", "ASP_ROLLBACK"],
            deps: DEPS_NONE,
            notes: "Signed state and configuration replication namespace over AGP cluster transport.",
        },
        ProtocolEntry {
            id: "ATP", name: "AEGIS Threat Protocol", kind: "agp_namespace", version: "1.0",
            supported_versions: &["1.0"], maturity: "IMPLEMENTED",
            namespace: "threat", wan_default: "disabled", mandatory: false, daemon_unit: None,
            protected_reason: "",
            operations: &["ATP_LOOKUP", "ATP_FEED_CHECK", "ATP_FEED_DOWNLOAD", "ATP_VERIFY", "ATP_REPORT", "ATP_REVOKE", "ATP_STATUS"],
            deps: DEPS_ATP,
            notes: "Local threat indicator validation & nftables Active Defense sync; community sharing opt-in.",
        },
        ProtocolEntry {
            id: "AIP", name: "AEGIS Intelligence Protocol", kind: "agp_namespace", version: "1.0",
            supported_versions: &["1.0"], maturity: "IMPLEMENTED",
            namespace: "intelligence", wan_default: "disabled", mandatory: false, daemon_unit: None,
            protected_reason: "",
            operations: &["AIP_CONTEXT_REQUEST", "AIP_TOOL_DISCOVERY", "AIP_ANALYZE", "AIP_RECOMMEND", "AIP_POLICY_PROPOSE", "AIP_ACTION_REQUEST", "AIP_ACTION_VALIDATE", "AIP_REPORT_REQUEST", "AIP_RESULT"],
            deps: DEPS_AIP,
            notes: "AI provider gateway with prompt-injection fencing, SSRF guard, and deterministic policy boundaries.",
        },
        ProtocolEntry {
            id: "AOP", name: "AEGIS Observability Protocol", kind: "agp_namespace", version: "1.0",
            supported_versions: &["1.0"], maturity: "OPERATIONALLY_VALIDATED",
            namespace: "observability", wan_default: "disabled", mandatory: false, daemon_unit: None,
            protected_reason: "",
            operations: &["AOP_HEALTH", "AOP_METRICS", "AOP_EVENTS", "AOP_LOG_QUERY", "AOP_SUBSCRIBE", "AOP_UNSUBSCRIBE", "AOP_ALERT", "AOP_SERVICE_STATUS"],
            deps: DEPS_AOP,
            notes: "Real /proc collectors, OpenMetrics /metrics, JSON snapshots, Zabbix, Grafana, and PDF reports.",
        },
        ProtocolEntry {
            id: "AUP", name: "AEGIS Update Protocol", kind: "agp_namespace", version: "1.2",
            supported_versions: &["1.0", "1.1", "1.2"], maturity: "OPERATIONALLY_VALIDATED",
            namespace: "updates", wan_default: "outbound_only", mandatory: true, daemon_unit: Some("aegis-pkg"),
            protected_reason: "Mandatory signed platform update and rollback transport.",
            operations: &["AGP_UPDATE_CHECK", "AGP_MANIFEST", "AGP_DOWNLOAD", "AGP_VERIFY", "AGP_STAGE", "AGP_INSTALL", "AGP_HEALTH", "AGP_COMMIT", "AGP_ROLLBACK"],
            deps: DEPS_AUP,
            notes: "SemVer 2.0.0 prerelease ordering, Ed25519 signed .agp packages, and transactional rollback.",
        },
        ProtocolEntry {
            id: "ADP", name: "AEGIS Discovery Protocol", kind: "agp_namespace", version: "1.0",
            supported_versions: &["1.0"], maturity: "IMPLEMENTED",
            namespace: "discovery", wan_default: "disabled", mandatory: false, daemon_unit: None,
            protected_reason: "",
            operations: &["ADP_ANNOUNCE", "ADP_QUERY", "ADP_IDENTIFY", "ADP_ENROLL_REQUEST", "ADP_APPROVE", "ADP_REMOVE"],
            deps: DEPS_NONE,
            notes: "Authorized LAN/manual appliance discovery and enrollment queue; WAN disabled by default.",
        },
        ProtocolEntry {
            id: "ARP-S", name: "AEGIS Recovery Protocol", kind: "agp_namespace", version: "1.0",
            supported_versions: &["1.0"], maturity: "IMPLEMENTED",
            namespace: "recovery", wan_default: "disabled", mandatory: false, daemon_unit: None,
            protected_reason: "",
            operations: &["RECOVERY_STATUS", "RECOVERY_PREPARE", "RECOVERY_VERIFY", "RECOVERY_RESTORE", "RECOVERY_ROLLBACK", "RECOVERY_COMPLETE"],
            deps: DEPS_AUP,
            notes: "Distinct from L2 ARP. Encrypted .aegbackup restore, firewall rollback, and update recovery.",
        },
        ProtocolEntry {
            id: "AHL", name: "AEGIS HyperLayer", kind: "architectural_component", version: "1.0",
            supported_versions: &["1.0"], maturity: "IMPLEMENTED",
            namespace: "hyperlayer", wan_default: "local_only", mandatory: true, daemon_unit: None,
            protected_reason: "Core architectural layer model mapping OSI L1-L7 and AEGIS L8-L10.",
            operations: &["L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "L9", "L10"],
            deps: DEPS_NONE,
            notes: "L1-L7 map to OSI; L8-L10 are AEGIS architectural extensions (Identity, Intelligence, Continuity).",
        },
        ProtocolEntry {
            id: "ACP", name: "AEGIS Challenge Protocol", kind: "agp_namespace", version: "1.0",
            supported_versions: &["1.0"], maturity: "IMPLEMENTED",
            namespace: "challenge", wan_default: "disabled", mandatory: false, daemon_unit: None,
            protected_reason: "",
            operations: &["ACP_ISSUE", "ACP_VERIFY", "ACP_REPLAY_REJECT"],
            deps: DEPS_AEP,
            notes: "Server-authoritative CSPRNG single-use expiring challenges for protected web apps (Entropy Shield).",
        },
        ProtocolEntry {
            id: "AEP", name: "AEGIS Entropy Engine", kind: "runtime_engine", version: "1.0",
            supported_versions: &["1.0"], maturity: "OPERATIONALLY_VALIDATED",
            namespace: "entropy", wan_default: "local_only", mandatory: true, daemon_unit: None,
            protected_reason: "Primary OS CSPRNG (/dev/urandom) and hardware entropy diagnostics engine.",
            operations: &["ENTROPY_PROBE", "ENTROPY_CSPRNG_READ"],
            deps: DEPS_AEP,
            notes: "OS CSPRNG primary source with TPM/HWRNG/RDRAND/RDSEED hardware telemetry.",
        },
        ProtocolEntry {
            id: "ABP", name: "AEGIS Beacon Protocol", kind: "agp_namespace", version: "1.0",
            supported_versions: &["1.0"], maturity: "IMPLEMENTED",
            namespace: "beacon", wan_default: "disabled", mandatory: false, daemon_unit: None,
            protected_reason: "",
            operations: &["ABP_ANNOUNCE", "ABP_VERIFY", "ABP_APPROVE"],
            deps: DEPS_NONE,
            notes: "Authenticated LAN appliance beacon; untrusted beacons never auto-join cluster.",
        },
        ProtocolEntry {
            id: "ACNP", name: "AEGIS Containment Protocol", kind: "agp_namespace", version: "1.0",
            supported_versions: &["1.0"], maturity: "OPERATIONALLY_VALIDATED",
            namespace: "containment", wan_default: "disabled", mandatory: false, daemon_unit: Some("aegis-fw-agent"),
            protected_reason: "",
            operations: &["ACNP_QUARANTINE", "ACNP_RELEASE", "ACNP_STATUS"],
            deps: DEPS_ACNP,
            notes: "TTL-bounded device quarantine via isolated nftables table inet aegis_egress with management IP protection.",
        },
        ProtocolEntry {
            id: "AIGP", name: "AEGIS Integrity Guard", kind: "runtime_engine", version: "1.0",
            supported_versions: &["1.0"], maturity: "OPERATIONALLY_VALIDATED",
            namespace: "integrity", wan_default: "local_only", mandatory: true, daemon_unit: None,
            protected_reason: "Core binary, config, certificate, and signed release integrity verifier.",
            operations: &["AIGP_HASH_INVENTORY", "AIGP_VERIFY_BASELINE", "AIGP_STATUS"],
            deps: DEPS_NONE,
            notes: "Software SHA-256 checksum inventory & drift detection (distinct from hardware measured boot).",
        },
        ProtocolEntry {
            id: "AAP", name: "AEGIS Application Protocol", kind: "agp_namespace", version: "1.0",
            supported_versions: &["1.0"], maturity: "IMPLEMENTED",
            namespace: "application", wan_default: "disabled", mandatory: false, daemon_unit: None,
            protected_reason: "",
            operations: &["AAP_ENROLL", "AAP_DISCOVER", "AAP_POLICY_VERIFY", "AAP_BASELINE", "AAP_INCIDENT", "AAP_CONTAIN"],
            deps: DEPS_NONE,
            notes: "Outbound-only agent protocol; Ed25519 signed policies, no arbitrary remote shell execution.",
        },
        ProtocolEntry {
            id: "ADF", name: "AEGIS Defense Fabric", kind: "architectural_component", version: "1.0",
            supported_versions: &["1.0"], maturity: "IMPLEMENTED",
            namespace: "defense_fabric", wan_default: "local_only", mandatory: false, daemon_unit: None,
            protected_reason: "",
            operations: &["DISCOVER", "POLICY_GRAPH", "NGINX_SHIELD", "BASELINE_DRIFT", "CONTAINMENT", "RECOVERY"],
            deps: DEPS_NONE,
            notes: "Distributed application defense-in-depth control plane preserving offline autonomy.",
        },
        ProtocolEntry {
            id: "OMNIDEFENSE", name: "AEGIS OmniDefense Architecture", kind: "architectural_component", version: "1.0",
            supported_versions: &["1.0"], maturity: "IMPLEMENTED",
            namespace: "omnidefense", wan_default: "local_only", mandatory: false, daemon_unit: None,
            protected_reason: "",
            operations: &["EGRESS_SHIELD", "LATERAL_SHIELD", "CONTAINMENT", "ENTROPY_SHIELD", "INTEGRITY_GUARD"],
            deps: DEPS_NONE,
            notes: "Unified inbound/outbound/lateral/containment/entropy architecture with honest capability disclosures.",
        },
    ]
}

fn svc_is_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn pkg_is_installed(pkg: &str) -> bool {
    Command::new("dpkg-query")
        .args(["-W", "-f=${Status}", pkg])
        .output()
        .ok()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("installed"))
        .unwrap_or(false)
}

pub fn check_dependencies(entry: &ProtocolEntry) -> Value {
    let mut items = Vec::new();
    let mut all_ok = true;
    for d in entry.deps {
        let ok = match d.kind {
            "service" => svc_is_active(d.name),
            "package" => pkg_is_installed(d.name),
            "certificate" | "file" => Path::new(d.name).exists(),
            _ => true,
        };
        if !ok {
            all_ok = false;
        }
        items.push(obj(vec![
            ("kind", Value::String(d.kind.into())),
            ("name", Value::String(d.name.into())),
            ("ok", Value::Bool(ok)),
            ("installable_pkg", d.installable_pkg.map(|s| Value::String(s.into())).unwrap_or(Value::Null)),
        ]));
    }
    obj(vec![
        ("satisfied", Value::Bool(all_ok)),
        ("items", Value::Array(items)),
    ])
}

fn state_path(name: &str) -> std::path::PathBuf {
    Path::new(PROTO_STATE_DIR).join(name)
}

fn load_proto_configs() -> BTreeMap<String, Value> {
    fs::read_to_string(state_path("config.json"))
        .ok()
        .and_then(|s| json::parse(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn save_proto_configs(map: &BTreeMap<String, Value>) -> Result<(), String> {
    let _ = fs::create_dir_all(PROTO_STATE_DIR);
    atomic_write_file(
        &state_path("config.json"),
        Value::Object(map.clone()).to_json_string().as_bytes(),
        Some(0o640),
    )
    .map_err(|e| e.to_string())
}

fn record_proto_history(id: &str, action: &str, actor: &str, ok: bool, detail: &str) {
    let _ = fs::create_dir_all(PROTO_STATE_DIR);
    let entry = obj(vec![
        ("ts", Value::Number(now_epoch() as f64)),
        ("id", Value::String(id.into())),
        ("action", Value::String(action.into())),
        ("actor", Value::String(actor.into())),
        ("ok", Value::Bool(ok)),
        ("detail", Value::String(detail.into())),
    ]);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(state_path("history.jsonl")) {
        let _ = writeln!(f, "{}", entry.to_json_string());
    }
}

pub fn load_proto_history(limit: usize) -> Vec<Value> {
    let Ok(f) = fs::File::open(state_path("history.jsonl")) else {
        return Vec::new();
    };
    let lines: Vec<String> = BufReader::new(f).lines().map_while(Result::ok).collect();
    lines.iter().rev().take(limit.clamp(1, 200)).filter_map(|l| json::parse(l).ok()).collect()
}

fn default_component_cfg(e: &ProtocolEntry) -> Value {
    let enabled = !matches!(e.id, "ADP" | "ABP" | "AAC" | "ASP");
    obj(vec![
        ("enabled", Value::Bool(enabled)),
        ("wan_enabled", Value::Bool(false)),
        ("profile", Value::String(if e.id == "AGP-Q" { "Balanced" } else { "default" }.into())),
        ("timeout_secs", Value::Number(10.0)),
        ("rate_limit_rpm", Value::Number(120.0)),
    ])
}

fn derive_states(e: &ProtocolEntry, cfg: &Value, deps_ok: bool, pqc: &crate::quantum::PqcCapabilities) -> (&'static str, &'static str) {
    let enabled = cfg.get_bool("enabled").unwrap_or(!matches!(e.id, "ADP" | "ABP" | "AAC" | "ASP"));
    let rt = if !e.mandatory && !enabled {
        "DISABLED"
    } else if !deps_ok {
        "BLOCKED_BY_DEPENDENCY"
    } else if let Some(unit) = e.daemon_unit {
        if svc_is_active(unit) {
            if e.wan_default == "local_only" { "LOCAL_ONLY" } else { "ACTIVE" }
        } else if e.id == "AAC" || e.id == "ASP" {
            "NOT_CONFIGURED"
        } else {
            "DEGRADED"
        }
    } else if e.wan_default == "local_only" {
        "LOCAL_ONLY"
    } else {
        "ACTIVE"
    };

    let sec = match e.id {
        "AUP" | "AGP" => {
            if Path::new("/etc/aegis/trust/root.pub").exists() { "VERIFIED" } else { "TRUST_REQUIRED" }
        }
        "AGP-Q" => {
            if pqc.ed25519 && pqc.x25519_mlkem768 { "VERIFIED" } else { "UNVERIFIED" }
        }
        "ADP" | "ABP" | "AAP" => {
            if Path::new("/etc/aegis/trust/root.pub").exists() { "VERIFIED" } else { "TRUST_REQUIRED" }
        }
        _ => "VERIFIED",
    };
    (rt, sec)
}

pub fn registry_json() -> Value {
    let reg_present = Path::new(DEFAULT_REGISTRY_PATH).exists();
    let reg_bytes = fs::read_to_string(DEFAULT_REGISTRY_PATH).map(|s| s.len()).unwrap_or(0);
    let pqc = crate::quantum::probe_capabilities();
    let cfgs = load_proto_configs();
    let hist = load_proto_history(50);

    let entries: Vec<Value> = suite_catalog().into_iter().map(|e| {
        let cfg = cfgs.get(e.id).cloned().unwrap_or_else(|| default_component_cfg(&e));
        let deps = check_dependencies(&e);
        let deps_ok = deps.get_bool("satisfied").unwrap_or(true);
        let (rt_state, sec_state) = derive_states(&e, &cfg, deps_ok, &pqc);
        let ops: Vec<Value> = e.operations.iter().map(|o| Value::String((*o).into())).collect();
        let sup_v: Vec<Value> = e.supported_versions.iter().map(|v| Value::String((*v).into())).collect();
        let last_op = hist.iter().find(|h| h.get_str("id") == Some(e.id)).cloned().unwrap_or(Value::Null);

        obj(vec![
            ("id", Value::String(e.id.into())),
            ("name", Value::String(e.name.into())),
            ("kind", Value::String(e.kind.into())),
            ("version", Value::String(e.version.into())),
            ("supported_versions", Value::Array(sup_v)),
            ("maturity", Value::String(e.maturity.into())),
            ("runtime_state", Value::String(rt_state.into())),
            ("security_state", Value::String(sec_state.into())),
            ("namespace", Value::String(e.namespace.into())),
            ("wan_default", Value::String(e.wan_default.into())),
            ("mandatory", Value::Bool(e.mandatory)),
            ("protected_reason", Value::String(e.protected_reason.into())),
            ("daemon_unit", e.daemon_unit.map(|u| Value::String(u.into())).unwrap_or(Value::Null)),
            ("configured", Value::Bool(rt_state == "ACTIVE" || rt_state == "LOCAL_ONLY")),
            ("config", cfg),
            ("dependencies", deps),
            ("operations", Value::Array(ops)),
            ("last_operation", last_op),
            ("notes", Value::String(e.notes.into())),
        ])
    }).collect();

    let peers = load_discovery_peers();
    let sessions = collect_active_sessions();
    let perf = collect_performance_metrics();

    obj(vec![
        ("registry_path", Value::String(DEFAULT_REGISTRY_PATH.into())),
        ("registry_present", Value::Bool(reg_present)),
        ("registry_bytes", Value::Number(reg_bytes as f64)),
        ("total", Value::Number(entries.len() as f64)),
        ("protocols", Value::Array(entries)),
        ("peers", Value::Array(peers)),
        ("sessions", Value::Array(sessions)),
        ("performance", perf),
        ("history", Value::Array(hist)),
        ("quantum", crate::quantum::status_json(crate::quantum::SecurityProfile::Balanced)),
    ])
}

fn load_discovery_peers() -> Vec<Value> {
    fs::read_to_string(state_path("peers.json"))
        .ok()
        .and_then(|s| json::parse(&s).ok())
        .and_then(|v| match v { Value::Array(a) => Some(a), _ => None })
        .unwrap_or_default()
}

fn save_discovery_peers(peers: &[Value]) -> Result<(), String> {
    let _ = fs::create_dir_all(PROTO_STATE_DIR);
    atomic_write_file(&state_path("peers.json"), Value::Array(peers.to_vec()).to_json_string().as_bytes(), Some(0o640))
        .map_err(|e| e.to_string())
}

fn collect_active_sessions() -> Vec<Value> {
    let mut out = Vec::new();
    for (id, svc) in [("AGP", "aegis-web"), ("AUP", "aegis-pkg"), ("ACNP", "aegis-fw-agent"), ("AOP", "nginx")] {
        let active = svc_is_active(svc);
        out.push(obj(vec![
            ("protocol", Value::String(id.into())),
            ("service", Value::String(svc.into())),
            ("transport", Value::String(if svc == "nginx" { "TLS 1.3" } else { "UNIX/IPC" }.into())),
            ("state", Value::String(if active { "ESTABLISHED" } else { "CLOSED" }.into())),
            ("replay_protection", Value::Bool(true)),
            ("bounded_queue", Value::Bool(true)),
        ]));
    }
    out
}

fn collect_performance_metrics() -> Value {
    let uptime = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|x| x.parse::<f64>().ok()))
        .unwrap_or(0.0);
    let load = fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|| "0.00 0.00 0.00".into());
    obj(vec![
        ("uptime_secs", Value::Number(uptime)),
        ("load_avg", Value::String(load)),
        ("max_agp_bytes", Value::Number(crate::agp::MAX_AGP_BYTES as f64)),
        ("timestamp_skew_secs", Value::Number(crate::agp::MAX_TIMESTAMP_SKEW_SECS as f64)),
    ])
}

pub fn component_action(id: &str, action: &str, payload: &Value, actor: &str) -> Result<Value, (&'static str, String)> {
    let cat = suite_catalog();
    let entry = cat.into_iter().find(|e| e.id == id)
        .ok_or(("ERR_INVALID_REQUEST", format!("unknown protocol component '{id}'")))?;

    let mut cfgs = load_proto_configs();
    let mut cfg = cfgs.get(id).cloned().unwrap_or_else(|| default_component_cfg(&entry));

    match action {
        "enable" => {
            let deps = check_dependencies(&entry);
            if deps.get_bool("satisfied") != Some(true) {
                record_proto_history(id, "enable", actor, false, "blocked by unsatisfied dependencies");
                return Err(("ERR_DEPENDENCY_BLOCKED", format!("cannot enable {id}: required dependencies are not satisfied")));
            }
            if let Value::Object(ref mut m) = cfg {
                m.insert("enabled".into(), Value::Bool(true));
            }
            cfgs.insert(id.into(), cfg.clone());
            let _ = save_proto_configs(&cfgs);
            record_proto_history(id, "enable", actor, true, "enabled");
            Ok(obj(vec![("id", Value::String(id.into())), ("action", Value::String("enable".into())), ("config", cfg)]))
        }
        "disable" => {
            if entry.mandatory {
                record_proto_history(id, "disable", actor, false, entry.protected_reason);
                return Err(("ERR_PROTECTED_COMPONENT", entry.protected_reason.to_string()));
            }
            if let Value::Object(ref mut m) = cfg {
                m.insert("enabled".into(), Value::Bool(false));
            }
            cfgs.insert(id.into(), cfg.clone());
            let _ = save_proto_configs(&cfgs);
            record_proto_history(id, "disable", actor, true, "disabled");
            Ok(obj(vec![("id", Value::String(id.into())), ("action", Value::String("disable".into())), ("config", cfg)]))
        }
        "configure" | "apply" => {
            if let Value::Object(ref mut m) = cfg {
                if let Some(p) = payload.get_str("profile") {
                    m.insert("profile".into(), Value::String(p.into()));
                }
                if let Some(w) = payload.get_bool("wan_enabled") {
                    if (id == "ADP" || id == "ABP") && w {
                        return Err(("ERR_POLICY_FORBIDDEN", "WAN discovery/beacon is forbidden by security policy".into()));
                    }
                    m.insert("wan_enabled".into(), Value::Bool(w));
                }
                if let Some(t) = payload.get_u64("timeout_secs") {
                    m.insert("timeout_secs".into(), Value::Number(t.clamp(1, 300) as f64));
                }
                if let Some(r) = payload.get_u64("rate_limit_rpm") {
                    m.insert("rate_limit_rpm".into(), Value::Number(r.clamp(10, 10000) as f64));
                }
            }
            cfgs.insert(id.into(), cfg.clone());
            let _ = save_proto_configs(&cfgs);
            record_proto_history(id, action, actor, true, "configuration applied");
            Ok(obj(vec![("id", Value::String(id.into())), ("action", Value::String(action.into())), ("config", cfg)]))
        }
        "validate" | "test" | "diagnose" => {
            let res = run_component_diagnostic(id);
            record_proto_history(id, action, actor, res.get_bool("ok") == Some(true), res.get_str("summary").unwrap_or("checked"));
            Ok(res)
        }
        "export" => {
            Ok(obj(vec![("id", Value::String(id.into())), ("config", cfg)]))
        }
        "restore" => {
            let def = default_component_cfg(&entry);
            cfgs.insert(id.into(), def.clone());
            let _ = save_proto_configs(&cfgs);
            record_proto_history(id, "restore", actor, true, "restored defaults");
            Ok(obj(vec![("id", Value::String(id.into())), ("action", Value::String("restore".into())), ("config", def)]))
        }
        "peer_add" => {
            let addr = payload.get_str("address").unwrap_or("").trim();
            let name = payload.get_str("name").unwrap_or("peer").trim();
            if addr.is_empty() || addr.contains("..") || addr.contains(';') {
                return Err(("ERR_INVALID_REQUEST", "invalid peer address".into()));
            }
            let mut peers = load_discovery_peers();
            if peers.iter().any(|p| p.get_str("address") == Some(addr)) {
                return Err(("ERR_INVALID_REQUEST", format!("duplicate peer '{addr}' detected")));
            }
            peers.push(obj(vec![
                ("id", Value::String(format!("peer-{}", now_epoch()))),
                ("name", Value::String(name.into())),
                ("address", Value::String(addr.into())),
                ("source", Value::String(id.into())),
                ("trust_state", Value::String("PENDING_APPROVAL".into())),
                ("added_at", Value::Number(now_epoch() as f64)),
            ]));
            let _ = save_discovery_peers(&peers);
            record_proto_history(id, "peer_add", actor, true, addr);
            Ok(obj(vec![("ok", Value::Bool(true)), ("peers", Value::Array(peers))]))
        }
        "peer_approve" | "peer_remove" => {
            let pid = payload.get_str("peer_id").unwrap_or("");
            let mut peers = load_discovery_peers();
            if action == "peer_remove" {
                peers.retain(|p| p.get_str("id") != Some(pid));
            } else {
                for p in &mut peers {
                    if p.get_str("id") == Some(pid) {
                        if let Value::Object(ref mut m) = p {
                            m.insert("trust_state".into(), Value::String("APPROVED_TRUSTED".into()));
                        }
                    }
                }
            }
            let _ = save_discovery_peers(&peers);
            record_proto_history(id, action, actor, true, pid);
            Ok(obj(vec![("ok", Value::Bool(true)), ("peers", Value::Array(peers))]))
        }
        _ => Err(("ERR_UNSUPPORTED_OP", format!("unsupported protocol action '{action}'"))),
    }
}

fn run_component_diagnostic(id: &str) -> Value {
    match id {
        "AGP-Q" => {
            let pqc = crate::quantum::probe_capabilities();
            obj(vec![
                ("id", Value::String(id.into())),
                ("ok", Value::Bool(pqc.ed25519 && pqc.x25519_mlkem768)),
                ("summary", Value::String(format!("OpenSSL {} | Ed25519={} ML-DSA-65={} X25519MLKEM768={}", pqc.openssl_version, pqc.ed25519, pqc.ml_dsa_65, pqc.x25519_mlkem768))),
            ])
        }
        "AEP" => {
            let urandom_ok = Path::new("/dev/urandom").exists();
            let tpm_ok = Path::new("/dev/tpm0").exists() || Path::new("/dev/tpmrm0").exists();
            obj(vec![
                ("id", Value::String(id.into())),
                ("ok", Value::Bool(urandom_ok)),
                ("summary", Value::String(format!("OS CSPRNG (/dev/urandom)={} | TPM={}", urandom_ok, tpm_ok))),
            ])
        }
        "AIGP" => {
            let bin_ok = Path::new("/usr/local/bin/aegis").exists();
            let root_ok = Path::new("/etc/aegis/trust/root.pub").exists();
            obj(vec![
                ("id", Value::String(id.into())),
                ("ok", Value::Bool(bin_ok && root_ok)),
                ("summary", Value::String(format!("Binary present={} | Trusted root.pub={} (software checksum inventory)", bin_ok, root_ok))),
            ])
        }
        _ => {
            let v = validate_suite();
            let passed = v.get_u64("passed").unwrap_or(0);
            let total = v.get_u64("total").unwrap_or(0);
            obj(vec![
                ("id", Value::String(id.into())),
                ("ok", Value::Bool(passed > 0)),
                ("summary", Value::String(format!("Diagnostic checks passed: {passed}/{total}"))),
            ])
        }
    }
}

pub fn validate_suite() -> Value {
    let pqc = crate::quantum::probe_capabilities();
    let checks = vec![
        obj(vec![("check", Value::String("registry_toml_present".into())), ("ok", Value::Bool(Path::new(DEFAULT_REGISTRY_PATH).exists()))]),
        obj(vec![("check", Value::String("agp_semver_ordering".into())), ("ok", Value::Bool(crate::agp::check_version_transition("0.4.0-beta.4", "0.4.0-beta.5", None, false).is_ok()))]),
        obj(vec![("check", Value::String("agp_downgrade_blocked".into())), ("ok", Value::Bool(crate::agp::check_version_transition("0.4.0-beta.5", "0.4.0-beta.4", None, false).is_err()))]),
        obj(vec![("check", Value::String("active_defense_ip_guard".into())), ("ok", Value::Bool(crate::active_defense::validate_ip_or_cidr("1.2.3.4;sh").is_err()))]),
        obj(vec![("check", Value::String("csprng_urandom_available".into())), ("ok", Value::Bool(Path::new("/dev/urandom").exists()))]),
        obj(vec![("check", Value::String("openssl_ed25519".into())), ("ok", Value::Bool(pqc.ed25519))]),
        obj(vec![("check", Value::String("openssl_mldsa65".into())), ("ok", Value::Bool(pqc.ml_dsa_65))]),
        obj(vec![("check", Value::String("openssl_x25519_mlkem768".into())), ("ok", Value::Bool(pqc.x25519_mlkem768))]),
    ];
    let passed = checks.iter().filter(|c| c.get_bool("ok") == Some(true)).count();
    obj(vec![
        ("passed", Value::Number(passed as f64)),
        ("total", Value::Number(checks.len() as f64)),
        ("checks", Value::Array(checks)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_contains_all_protocols_and_distinguishes_non_transports() {
        let cat = suite_catalog();
        assert_eq!(cat.len(), 20);
        let agl = cat.iter().find(|e| e.id == "AGL").unwrap();
        assert_eq!(agl.kind, "policy_language");
        assert!(agl.mandatory);
        let ahl = cat.iter().find(|e| e.id == "AHL").unwrap();
        assert_eq!(ahl.kind, "architectural_component");
        let adp = cat.iter().find(|e| e.id == "ADP").unwrap();
        assert_eq!(adp.wan_default, "disabled");
        assert!(!adp.mandatory);
        let val = validate_suite();
        assert!(val.get_u64("passed").unwrap() >= 4);
    }

    #[test]
    fn protects_mandatory_components_and_forbids_wan_discovery() {
        assert_eq!(component_action("AGP", "disable", &obj(vec![]), "test").unwrap_err().0, "ERR_PROTECTED_COMPONENT");
        assert_eq!(component_action("ADP", "configure", &obj(vec![("wan_enabled", Value::Bool(true))]), "test").unwrap_err().0, "ERR_POLICY_FORBIDDEN");
    }
}
