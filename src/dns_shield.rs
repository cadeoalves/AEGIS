//! AEGIS DNS Shield — Native DNS Security Engine (Phase 17.6.3)
//!
//! Integrates deterministic category filtering, administrator allowlist/blocklist,
//! SSRF-safe filter list ingestion, precedence-ordered domain testing, live
//! journal/dnsmasq query stats, and transactional dnsmasq config rendering.
//! Zero external AI required in the critical DNS path. Pure safe Rust.

use crate::auth::now_epoch;
use crate::json::{obj, parse, Value};
use crate::store::atomic_write_file;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const DNS_SHIELD_DIR: &str = "/var/lib/aegis/dns_shield";
const CFG_FILE: &str = "/var/lib/aegis/dns_shield/config.json";
pub const AI_MODE_FILE: &str = "/var/lib/aegis/dns_shield/ai-mode.json";
pub const AI_STATE_FILE: &str = "/var/lib/aegis/dns_shield/ai-observation.json";
pub const UNBOUND_SHIELD_CONF: &str = "/etc/unbound/unbound.conf.d/aegis-dns-shield.conf";
pub const DNSMASQ_SHIELD_CONF: &str = "/etc/dnsmasq.d/aegis-dns-shield.conf";

pub const CATEGORIES: &[(&str, &str, &str)] = &[
    ("ads", "Advertising", "Ad networks, banner & pop-up domains"),
    ("tracking", "Anti-Tracking", "Analytics, telemetry & tracking pixels"),
    ("malware", "Malware & C2", "Malware distribution, botnets & C2 indicators"),
    ("phishing", "Phishing", "Credential harvesting & fake brand domains"),
    ("cryptomining", "Cryptomining", "Browser & pool cryptomining infrastructure"),
    ("tunnels", "Tunnel & Proxy", "Unauthorized tunneling & proxy endpoints"),
    ("adult", "Adult Content", "Adult content categories (optional)"),
    ("gambling", "Gambling", "Gambling & betting domains (optional)"),
    ("social", "Social Networks", "Social media platforms (optional)"),
];

/// Curated minimal deterministic seed indicators (synthetic + well-known category test fixtures).
/// Production lists can be imported via Filter List Manager with SSRF protection.
pub fn category_seed_domains(cat: &str) -> &'static [&'static str] {
    match cat {
        "ads" => &["ads.aegis-test.invalid", "ads-test.aegis.lab", "doubleclick-test.aegis.lab", "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com", "adnxs.com", "adsrvr.org", "ads.pubmatic.com", "rubiconproject.com", "criteo.com"],
        "tracking" => &["tracker-test.aegis.lab", "telemetry-test.aegis.lab", "pixel.aegis-test.invalid", "scorecardresearch.com", "quantserve.com", "demdex.net", "imrworldwide.com", "analytics.google.com", "google-analytics.com", "hotjar.io"],
        "malware" => &["malware-test.aegis.lab", "c2-test.aegis.lab"],
        "phishing" => &["phishing-test.aegis.lab"],
        "cryptomining" => &["miner-test.aegis.lab"],
        "tunnels" => &["tunnel-test.aegis.lab", "ngrok-test.aegis.lab"],
        "adult" => &["adult-test.aegis.lab"],
        "gambling" => &["gambling-test.aegis.lab"],
        "social" => &["social-test.aegis.lab"],
        _ => &[],
    }
}

pub fn upstream_profiles() -> Vec<Value> {
    vec![
        obj(vec![("id", Value::String("cloudflare".into())), ("name", Value::String("Cloudflare Standard".into())), ("servers", Value::String("1.1.1.1,1.0.0.1".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("cloudflare_malware".into())), ("name", Value::String("Cloudflare Malware Blocking".into())), ("servers", Value::String("1.1.1.2,1.0.0.2".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("cloudflare_family".into())), ("name", Value::String("Cloudflare Family".into())), ("servers", Value::String("1.1.1.3,1.0.0.3".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("quad9".into())), ("name", Value::String("Quad9 Threat Blocking".into())), ("servers", Value::String("9.9.9.9,149.112.112.112".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("google".into())), ("name", Value::String("Google Public DNS".into())), ("servers", Value::String("8.8.8.8,8.8.4.4".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("adguard".into())), ("name", Value::String("AdGuard DNS".into())), ("servers", Value::String("94.140.14.14,94.140.15.15".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("opendns".into())), ("name", Value::String("OpenDNS".into())), ("servers", Value::String("208.67.222.222,208.67.220.220".into())), ("dot", Value::Bool(false)), ("dnssec", Value::Bool(false))]),
        obj(vec![("id", Value::String("unbound_local".into())), ("name", Value::String("Local Unbound Recursive".into())), ("servers", Value::String("127.0.0.1#5335".into())), ("dot", Value::Bool(false)), ("dnssec", Value::Bool(true))]),
    ]
}

pub fn default_config() -> Value {
    let mut cats = BTreeMap::new();
    for (id, _, _) in CATEGORIES {
        let on = matches!(*id, "ads" | "tracking" | "malware" | "phishing" | "cryptomining");
        cats.insert((*id).to_string(), Value::Bool(on));
    }
    obj(vec![
        ("enabled", Value::Bool(true)),
        ("response_mode", Value::String("nxdomain".into())),
        ("upstream_profile", Value::String("cloudflare_malware".into())),
        ("block_external_dns_53", Value::Bool(false)),
        ("ai_async_classification", Value::Bool(true)),
        ("categories", Value::Object(cats)),
        ("allowlist", Value::Array(vec![Value::String("fw.aegis.lab".into()), Value::String("debian.org".into()), Value::String("github.com".into()), Value::String("githubusercontent.com".into()), Value::String("githubassets.com".into())])),
        ("blocklist", Value::Array(Vec::new())),
        ("sources", Value::Array(vec![
            obj(vec![("id", Value::String("hagezi".into())), ("name", Value::String("HaGeZi Multi Pro (compatible)".into())), ("url", Value::String("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro.txt".into())), ("format", Value::String("plain".into())), ("license", Value::String("GPL-3.0".into())), ("enabled", Value::Bool(false)), ("last_count", Value::Number(0.0))]),
            obj(vec![("id", Value::String("oisd".into())), ("name", Value::String("OISD Big (compatible)".into())), ("url", Value::String("https://big.oisd.nl/domainswild".into())), ("format", Value::String("plain".into())), ("license", Value::String("See upstream".into())), ("enabled", Value::Bool(false)), ("last_count", Value::Number(0.0))]),
            obj(vec![("id", Value::String("stevenblack".into())), ("name", Value::String("StevenBlack Hosts".into())), ("url", Value::String("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".into())), ("format", Value::String("hosts".into())), ("license", Value::String("MIT".into())), ("enabled", Value::Bool(false)), ("last_count", Value::Number(0.0))]),
            obj(vec![("id", Value::String("urlhaus".into())), ("name", Value::String("abuse.ch URLhaus Hostfile".into())), ("url", Value::String("https://urlhaus.abuse.ch/downloads/hostfile/".into())), ("format", Value::String("hosts".into())), ("license", Value::String("CC0".into())), ("enabled", Value::Bool(false)), ("last_count", Value::Number(0.0))]),
        ])),
        ("updated_epoch", Value::Number(now_epoch() as f64)),
    ])
}

pub fn load_ai_mode() -> crate::ai::AiMode {
    fs::read_to_string(AI_MODE_FILE).ok().and_then(|s|parse(&s).ok())
        .and_then(|v|v.get_str("mode").and_then(crate::ai::AiMode::parse))
        .unwrap_or(crate::ai::AiMode::Advisory)
}

pub fn save_ai_mode(mode: crate::ai::AiMode) -> Result<(), String> {
    let v=obj(vec![("mode",Value::String(mode.as_str().into()))]);
    atomic_write_file(Path::new(AI_MODE_FILE), v.to_json_string().as_bytes(), Some(0o640)).map_err(|e|e.to_string())
}

pub fn native_unbound() -> bool {
    Path::new("/etc/unbound/unbound.conf.d/aegis-installer-lan.conf").exists()
        || Path::new(UNBOUND_SHIELD_CONF).exists()
}

pub fn load_config() -> Value {
    fs::read_to_string(CFG_FILE)
        .ok()
        .and_then(|s| parse(&s).ok())
        .unwrap_or_else(default_config)
}

pub fn save_config(cfg: &Value) -> Result<Value, String> {
    fs::create_dir_all(DNS_SHIELD_DIR).map_err(|e| format!("dns_shield mkdir failed: {e}"))?;
    let mut m = cfg.as_object().cloned().unwrap_or_default();
    // Sanitize allowlist/blocklist domains
    for k in ["allowlist", "blocklist"] {
        if let Some(Value::Array(arr)) = m.get(k).cloned() {
            let clean: Vec<Value> = arr.iter()
                .filter_map(|v| v.as_str())
                .filter_map(normalize_domain)
                .map(Value::String)
                .collect();
            m.insert(k.into(), Value::Array(clean));
        }
    }
    m.insert("updated_epoch".into(), Value::Number(now_epoch() as f64));
    let out = Value::Object(m);
    atomic_write_file(Path::new(CFG_FILE), out.to_json_string().as_bytes(), Some(0o640))
        .map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn normalize_domain(raw: &str) -> Option<String> {
    let s = raw.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 || s.contains('/') || s.contains(' ') || s.contains(';') {
        return None;
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') {
        return None;
    }
    // Reject IP literals as domain rules
    if s.split('.').any(|p| p.is_empty() || p.len()>63 || p.starts_with('-') || p.ends_with('-')) { return None; }
    if s.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    Some(s)
}

/// Validates filter list URLs against SSRF (must be https://, reject loopback/RFC1918/metadata hosts).
pub fn validate_source_url(url: &str) -> Result<(), String> {
    let u = url.trim().to_ascii_lowercase();
    if !u.starts_with("https://") {
        return Err("Only HTTPS filter list URLs are permitted".into());
    }
    let host_part = u.trim_start_matches("https://").split('/').next().unwrap_or("");
    let host = host_part.split(':').next().unwrap_or("");
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".local")
        || host.starts_with("127.")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.starts_with("169.254.")
        || host.starts_with("172.16.")
        || host.starts_with("172.17.")
        || host.starts_with("172.18.")
        || host.starts_with("172.19.")
        || host.starts_with("172.2")
        || host.starts_with("172.30.")
        || host.starts_with("172.31.")
        || host.contains('[')
    {
        return Err("SSRF protection rejected private or local filter list URL".into());
    }
    Ok(())
}

/// Parses hosts-file, plain-domain, or Adblock `||domain^` entries (ignores cosmetic/script rules!).
pub fn parse_filter_list_lines(raw: &str, max_entries: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for ln in raw.lines() {
        let t = ln.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('!') || t.contains("##") || t.contains("#@#") || t.contains("#?#") {
            continue;
        }
        let cand = if let Some(rest) = t.strip_prefix("||") {
            rest.split('^').next().unwrap_or("").split('$').next().unwrap_or("")
        } else if t.starts_with("0.0.0.0 ") || t.starts_with("127.0.0.1 ") {
            t.split_whitespace().nth(1).unwrap_or("")
        } else {
            t.split_whitespace().next().unwrap_or("")
        };
        if let Some(dom) = normalize_domain(cand) {
            if dom != "localhost" && dom.contains('.') {
                seen.insert(dom);
                if seen.len() >= max_entries { break; }
            }
        }
    }
    seen.into_iter().collect()
}

fn domain_matches(query: &str, rule: &str) -> bool {
    query == rule || query.ends_with(&format!(".{rule}"))
}

/// Evaluates exact policy precedence: allowlist > explicit blocklist > enabled categories > default allow.
pub fn evaluate_domain(cfg: &Value, raw_domain: &str) -> Value {
    let Some(dom) = normalize_domain(raw_domain) else {
        return obj(vec![("domain", Value::String(raw_domain.into())), ("decision", Value::String("invalid".into())), ("reason", Value::String("Invalid domain syntax".into()))]);
    };
    if !cfg.get_bool("enabled").unwrap_or(true) {
        return obj(vec![("domain", Value::String(dom)), ("decision", Value::String("allow".into())), ("layer", Value::String("DNS Shield".into())), ("reason", Value::String("DNS Shield disabled".into()))]);
    }
    if let Some(Value::Array(allow)) = cfg.get("allowlist") {
        for a in allow {
            if let Some(rule) = a.as_str() {
                if domain_matches(&dom, rule) {
                    return obj(vec![("domain", Value::String(dom)), ("decision", Value::String("allow".into())), ("layer", Value::String("DNS Shield".into())), ("matched_rule", Value::String(rule.into())), ("category", Value::String("allowlist".into())), ("reason", Value::String("Matched explicit administrator allowlist".into()))]);
                }
            }
        }
    }
    if let Some(Value::Array(block)) = cfg.get("blocklist") {
        for b in block {
            if let Some(rule) = b.as_str() {
                if domain_matches(&dom, rule) {
                    return obj(vec![("domain", Value::String(dom)), ("decision", Value::String("block".into())), ("layer", Value::String("DNS Shield".into())), ("matched_rule", Value::String(rule.into())), ("category", Value::String("custom_blocklist".into())), ("response", Value::String(cfg.get_str("response_mode").unwrap_or("nxdomain").into())), ("reason", Value::String("Matched explicit administrator blocklist".into()))]);
                }
            }
        }
    }
    if let Some(Value::Object(cats)) = cfg.get("categories") {
        for (cat, on_v) in cats {
            if on_v.as_bool().unwrap_or(false) {
                for rule in category_seed_domains(cat) {
                    if domain_matches(&dom, rule) {
                        return obj(vec![("domain", Value::String(dom)), ("decision", Value::String("block".into())), ("layer", Value::String("DNS Shield".into())), ("matched_rule", Value::String((*rule).into())), ("category", Value::String(cat.clone())), ("response", Value::String(cfg.get_str("response_mode").unwrap_or("nxdomain").into())), ("reason", Value::String(format!("Blocked by category '{cat}'")))]);
                    }
                }
            }
        }
    }
    obj(vec![("domain", Value::String(dom)), ("decision", Value::String("allow".into())), ("layer", Value::String("DNS Shield".into())), ("category", Value::String("none".into())), ("reason", Value::String("No blocking rule matched".into()))])
}

/// The native appliance uses Unbound on LAN:53 (DHCP remains port=0).
/// A more-specific transparent zone overrides an ancestor's blocked zone.
pub fn render_unbound_shield_conf(cfg: &Value) -> String {
    let mut out = String::from("# AEGIS DNS Shield — managed\nserver:\n");
    if cfg.get_bool("enabled").unwrap_or(true) {out.push_str("  log-queries: yes\n  log-local-actions: yes\n");} else {out.push_str("  log-queries: no\n  log-local-actions: no\n");}
    if !cfg.get_bool("enabled").unwrap_or(true) { return out; }
    let mut allow = BTreeSet::new();
    let mut block = BTreeSet::new();
    for (key, set) in [("allowlist", &mut allow), ("blocklist", &mut block)] {
        if let Some(arr) = cfg.get(key).and_then(|v| v.as_array()) {
            for v in arr { if let Some(d) = v.as_str().and_then(normalize_domain) { set.insert(d); } }
        }
    }
    if let Some(Value::Object(cats)) = cfg.get("categories") {
        for (cat,on) in cats {
            if on.as_bool().unwrap_or(false) {
                for d in category_seed_domains(cat) { block.insert((*d).into()); }
            }
        }
    }
    let kind=if cfg.get_str("response_mode")==Some("zero_ip") {"always_null"} else {"always_nxdomain"};
    for d in block.iter().filter(|d| !allow.iter().any(|a|domain_matches(d,a))) {
        out.push_str(&format!("  local-zone: \"{d}.\" {kind}\n"));
    }
    for d in allow.iter().filter(|a| block.iter().any(|b|domain_matches(a,b))) {
        out.push_str(&format!("  local-zone: \"{d}.\" transparent\n"));
    }
    out
}

/// Renders `/etc/dnsmasq.d/aegis-dns-shield.conf` from active DNS Shield config (zero port conflicts!).
pub fn render_dnsmasq_shield_conf(cfg: &Value) -> String {
    if !cfg.get_bool("enabled").unwrap_or(true) {
        return "# AEGIS DNS Shield (disabled)\n".into();
    }
    let mode = cfg.get_str("response_mode").unwrap_or("nxdomain");
    let target = if mode == "zero_ip" { "0.0.0.0" } else { "" };
    let mut allow_set: BTreeSet<String> = BTreeSet::new();
    if let Some(Value::Array(arr)) = cfg.get("allowlist") {
        for v in arr {
            if let Some(s) = v.as_str().and_then(normalize_domain) { allow_set.insert(s); }
        }
    }
    let mut blocked: BTreeSet<String> = BTreeSet::new();
    if let Some(Value::Array(arr)) = cfg.get("blocklist") {
        for v in arr {
            if let Some(s) = v.as_str().and_then(normalize_domain) { blocked.insert(s); }
        }
    }
    if let Some(Value::Object(cats)) = cfg.get("categories") {
        for (cat, on_v) in cats {
            if on_v.as_bool().unwrap_or(false) {
                for rule in category_seed_domains(cat) { blocked.insert((*rule).to_string()); }
            }
        }
    }
    let mut out = String::from("# Generated by AEGIS DNS Shield (managed — do not edit manually)\n");
    for dom in &blocked {
        if allow_set.iter().any(|a| domain_matches(dom, a)) { continue; }
        if target.is_empty() {
            out.push_str(&format!("address=/{dom}/\n"));
        } else {
            out.push_str(&format!("address=/{dom}/{target}\n"));
        }
    }
    out
}

/// Real DNS stats & recent query log parsed from journald (`aegis-lab-dnsmasq` or `dnsmasq`). Zero mock data!
pub fn live_stats() -> Value {
    if native_unbound() {
        if let Some(v)=fs::read_to_string(AI_STATE_FILE).ok().and_then(|s|parse(&s).ok()).filter(|v|now_epoch().saturating_sub(v.get_u64("timestamp").unwrap_or(0))<90).and_then(|v|v.get("stats").cloned()) { return v; }
    }
    collect_live_stats()
}

pub fn collect_live_stats() -> Value {
    let mut total = 0u64;
    let mut blocked = 0u64;
    let mut cached = 0u64;
    let mut domains: BTreeMap<String, u64> = BTreeMap::new();
    let mut blocked_domains: BTreeMap<String, u64> = BTreeMap::new();
    let mut clients: BTreeMap<String, u64> = BTreeMap::new();
    let mut recent = Vec::new();
    let mut collector_ok = false;

    for unit in ["aegis-lab-dnsmasq", "dnsmasq"] {
        if let Ok(o) = Command::new("journalctl").args(["-u", unit, "--no-pager", "-n", "400", "-o", "short-unix"]).output() {
            if o.status.success() {
                collector_ok = true;
            }
            let txt = String::from_utf8_lossy(&o.stdout);
            for ln in txt.lines() {
                let ts_epoch = ln.split_whitespace().next()
                    .and_then(|s| s.split('.').next())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                if ln.contains("query[") {
                    total += 1;
                    if let Some(after) = ln.split("query[").nth(1) {
                        let qtype = after.split(']').next().unwrap_or("A").to_string();
                        let rest = after.split(']').nth(1).unwrap_or("");
                        let parts: Vec<&str> = rest.split_whitespace().collect();
                        if parts.len() >= 3 {
                            let qdom = parts[0].to_string();
                            let cli = parts[2].to_string();
                            *domains.entry(qdom.clone()).or_insert(0) += 1;
                            *clients.entry(cli.clone()).or_insert(0) += 1;
                            recent.push(obj(vec![
                                ("timestamp_epoch", Value::Number(ts_epoch as f64)),
                                ("domain", Value::String(qdom)),
                                ("qtype", Value::String(qtype)),
                                ("client", Value::String(cli)),
                                ("event", Value::String("allowed".into())),
                                ("resolver", Value::String(unit.into())),
                            ]));
                        }
                    }
                } else if ln.contains("config ") && (ln.contains("is NXDOMAIN") || ln.contains("is 0.0.0.0")) {
                    blocked += 1;
                    if let Some(after) = ln.split("config ").nth(1) {
                        let qdom = after.split_whitespace().next().unwrap_or("").to_string();
                        if !qdom.is_empty() { *blocked_domains.entry(qdom.clone()).or_insert(0) += 1; }
                        recent.push(obj(vec![
                            ("timestamp_epoch", Value::Number(ts_epoch as f64)),
                            ("domain", Value::String(qdom)),
                            ("qtype", Value::String("A".into())),
                            ("client", Value::String(String::new())),
                            ("event", Value::String("blocked".into())),
                            ("resolver", Value::String("dns-shield".into())),
                        ]));
                    }
                } else if ln.contains("cached ") {
                    cached += 1;
                }
            }
            if total > 0 { break; }
        }
    }
    if Path::new(UNBOUND_SHIELD_CONF).exists() {
        total=0; blocked=0; cached=0; domains.clear(); blocked_domains.clear(); clients.clear(); recent.clear();
        collector_ok=false;
        if let Ok(o)=Command::new("journalctl").args(["-u","unbound","--no-pager","-n","500","--since","2 minutes ago","-o","short-unix"]).output() {
            collector_ok=o.status.success();
            let cfg=load_config();
            for ln in String::from_utf8_lossy(&o.stdout).lines() {
                let Some(rest)=ln.split("info: ").nth(1) else { continue; };
                let p:Vec<&str>=rest.split_whitespace().collect();
                if p.len()!=4 || p[0].parse::<std::net::IpAddr>().is_err() || p[3]!="IN" {continue;}
                let Some(domain)=normalize_domain(p[1]) else {continue;};
                let ts=ln.split_whitespace().next().and_then(|s|s.split('.').next()).and_then(|s|s.parse::<u64>().ok()).unwrap_or(0);
                let policy=evaluate_domain(&cfg,&domain);
                let matched=policy.get_str("decision")==Some("block");
                total+=1;
                // Query logs prove a query occurred, not the response; count policy matches separately.
                if matched {blocked+=1;*blocked_domains.entry(domain.clone()).or_insert(0)+=1;}
                *domains.entry(domain.clone()).or_insert(0)+=1;
                *clients.entry(p[0].into()).or_insert(0)+=1;
                recent.push(obj(vec![("timestamp_epoch",Value::Number(ts as f64)),("domain",Value::String(domain)),("client",Value::String(p[0].into())),("qtype",Value::String(p[2].into())),("event",Value::String(if matched {"policy_match"} else {"observed"}.into())),("resolver",Value::String("unbound".into()))]));
            }
        }
    }
    recent.reverse();
    recent.truncate(80);

    let top = |m: BTreeMap<String, u64>| -> Vec<Value> {
        let mut v: Vec<(String, u64)> = m.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1));
        v.into_iter().take(10).map(|(k, c)| obj(vec![("name", Value::String(k)), ("count", Value::Number(c as f64))])).collect()
    };
    let blk_pct = if total > 0 { ((blocked as f64 / total as f64) * 1000.0).round() / 10.0 } else { 0.0 };
    let hit_pct = if total > 0 { ((cached as f64 / total as f64) * 1000.0).round() / 10.0 } else { 0.0 };

    obj(vec![
        ("timestamp_epoch", Value::Number(now_epoch() as f64)),
        ("counter_semantics", Value::String(if Path::new(UNBOUND_SHIELD_CONF).exists() {"observed queries and policy matches; not response-confirmed" } else {"dnsmasq response logs"}.into())),
        ("collector_status", Value::String(if collector_ok { "live".into() } else { "unavailable".into() })),
        ("total_queries", Value::Number(total as f64)),
        ("allowed_queries", Value::Number(total.saturating_sub(blocked) as f64)),
        ("policy_matches", Value::Number(blocked as f64)),
        ("blocked_queries", Value::Number(if Path::new(UNBOUND_SHIELD_CONF).exists() {0.0} else {blocked as f64})),
        ("total_blocked", Value::Number(if Path::new(UNBOUND_SHIELD_CONF).exists() {0.0} else {blocked as f64})),
        ("cached_queries", Value::Number(cached as f64)),
        ("cache_hits", Value::Number(cached as f64)),
        ("unique_clients", Value::Number(clients.len() as f64)),
        ("unique_domains", Value::Number(domains.len() as f64)),
        ("block_percent", Value::Number(if Path::new(UNBOUND_SHIELD_CONF).exists() {0.0} else {blk_pct})),
        ("cache_hit_percent", Value::Number(hit_pct)),
        ("top_domains", Value::Array(top(domains))),
        ("top_blocked", Value::Array(top(blocked_domains))),
        ("top_clients", Value::Array(top(clients))),
        ("recent_events", Value::Array(recent)),
    ])
}

/// AI can only introduce bounded temporary domain containment in explicitly
/// authorized modes. Protected infrastructure and manual allowlists always win.
pub fn autonomous_cycle(cfg: &Value, mode: crate::ai::AiMode, stats: &Value, previous: &Value, now: u64) -> Value {
    use crate::ai::AiMode;
    use crate::dns::DnsAction;
    let enabled=cfg.get_bool("enabled").unwrap_or(true) && cfg.get_bool("ai_async_classification").unwrap_or(true);
    let automatic=enabled && matches!(mode,AiMode::ExplicitAutonomous|AiMode::HighSecurity);
    let protected=|d:&str| {
        !d.contains('.') || ["local","lan","localhost","internal","home.arpa","in-addr.arpa","ip6.arpa","debian.org","github.com","githubusercontent.com","githubassets.com","aegis.local","aegis.lab","inmg.com.br"].iter().any(|r|domain_matches(d,r))
        || evaluate_domain(cfg,d).get_str("category")==Some("allowlist")
    };
    let mut rules:BTreeMap<String,Value>=BTreeMap::new();
    if automatic {
        if let Some(old)=previous.get("rules").and_then(Value::as_array) {
            for r in old.iter().take(128) {
                if let Some(d)=r.get_str("domain").and_then(normalize_domain) {
                    if !protected(&d) && r.get_u64("expires_at").unwrap_or(0)>now && r.get_u64("expires_at").unwrap_or(0)<=now+300 {rules.insert(d,r.clone());}
                }
            }
        }
    }
    let mut findings=Vec::new();
    let mut seen=BTreeSet::new();
    let mut engine=crate::dns_intel::DnsIntelEngine::default();
    let mut added=0;
    if enabled && mode!=AiMode::Disabled {
        if let Some(events)=stats.get("recent_events").and_then(Value::as_array) {
            for ev in events.iter().take(80) {
                let ts=ev.get_u64("timestamp_epoch").unwrap_or(0);
                if ts>now || now.saturating_sub(ts)>60 {continue;}
                let Some(d)=ev.get_str("domain").and_then(normalize_domain) else {continue;};
                if protected(&d) || !seen.insert(d.clone()) || evaluate_domain(cfg,&d).get_str("decision")==Some("block") {continue;}
                let a=engine.evaluate(&d,"dns-shield","",ev.get_str("qtype").unwrap_or("A"),0.0,300,false);
                if matches!(a.action,DnsAction::Alert|DnsAction::Block) {
                    let mut record=a.to_json(false).as_object().cloned().unwrap_or_default();
                    let eligible=automatic && a.action==DnsAction::Block && a.confidence>=0.85 && a.evidence.len()>=2;
                    if eligible && added<8 && rules.len()<128 && !rules.contains_key(&d) {
                        record.insert("expires_at".into(),Value::Number((now+120) as f64));
                        rules.insert(d,Value::Object(record.clone())); added+=1;
                    }
                    findings.push(Value::Object(record));
                }
            }
        }
    }
    obj(vec![("mode",Value::String(mode.as_str().into())),("automatic",Value::Bool(automatic)),("timestamp",Value::Number(now as f64)),("engine",Value::String("local multi-signal DNS intelligence".into())),("external_ai",Value::Bool(false)),("rules",Value::Array(rules.into_values().collect())),("findings",Value::Array(findings)),("stats",stats.clone())])
}

pub fn with_ai_rules(cfg:&Value, state:&Value)->Value {
    let mut m=cfg.as_object().cloned().unwrap_or_default();
    let mut blocks=m.get("blocklist").and_then(Value::as_array).map(|a|a.to_vec()).unwrap_or_default();
    if let Some(rules)=state.get("rules").and_then(Value::as_array) {
        for r in rules { if let Some(d)=r.get_str("domain").and_then(normalize_domain) {blocks.push(Value::String(d));} }
    }
    m.insert("blocklist".into(),Value::Array(blocks)); Value::Object(m)
}

pub fn overview_json() -> Value {
    let cfg = load_config();
    let cats: Vec<Value> = CATEGORIES.iter().map(|(id, name, desc)| {
        let on = cfg.get("categories").and_then(|m| m.get_bool(id)).unwrap_or(false);
        obj(vec![
            ("id", Value::String((*id).into())),
            ("name", Value::String((*name).into())),
            ("description", Value::String((*desc).into())),
            ("enabled", Value::Bool(on)),
            ("seed_count", Value::Number(category_seed_domains(id).len() as f64)),
        ])
    }).collect();
    obj(vec![
        ("config", cfg),
        ("categories_meta", Value::Array(cats)),
        ("upstream_profiles", Value::Array(upstream_profiles())),
        ("stats", live_stats()),
        ("shield_file", Value::String(if Path::new(UNBOUND_SHIELD_CONF).exists() { UNBOUND_SHIELD_CONF } else { DNSMASQ_SHIELD_CONF }.into())),
        ("shield_file_exists", Value::Bool(Path::new(UNBOUND_SHIELD_CONF).exists() || Path::new(DNSMASQ_SHIELD_CONF).exists())),
        ("resolver_active", Value::Bool(Command::new("systemctl").args(["is-active","--quiet",if Path::new(UNBOUND_SHIELD_CONF).exists() {"unbound"} else {"dnsmasq"}]).status().map(|s|s.success()).unwrap_or(false))),
        ("ai_mode", Value::String(load_ai_mode().as_str().into())),
        ("ai_observation", fs::read_to_string(AI_STATE_FILE).ok().and_then(|s|parse(&s).ok()).filter(|v|now_epoch().saturating_sub(v.get_u64("timestamp").unwrap_or(0))<90).unwrap_or(Value::Null)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autonomous_dns_enforces_mode_expiry_and_exceptions() {
        use crate::ai::AiMode;
        let cfg=default_config();
        let now=1000;
        let sample="x9z8q7w6r5t4y3p2k1j0m9n8b7v6c5x4z3q2w1r0t9y8p7k6j5m4n3b2v1.example.com";
        let event=|d:&str|obj(vec![("domain",Value::String(d.into())),("timestamp_epoch",Value::Number(now as f64)),("qtype",Value::String("TXT".into()))]);
        let stats=obj(vec![("recent_events",Value::Array(vec![event(sample),event(&format!("{sample}.github.com")),event("www.debian.org")]))]);
        let advisory=autonomous_cycle(&cfg,AiMode::Advisory,&stats,&Value::Null,now);
        assert!(advisory.get("rules").unwrap().as_array().unwrap().is_empty());
        let auto=autonomous_cycle(&cfg,AiMode::ExplicitAutonomous,&stats,&Value::Null,now);
        let rules=auto.get("rules").unwrap().as_array().unwrap();
        assert_eq!(rules.len(),1,"{}",auto.to_json_string());
        assert_eq!(rules[0].get_str("domain"),Some(sample));
        assert!(render_unbound_shield_conf(&with_ai_rules(&cfg,&auto)).contains(sample));
        let expired=autonomous_cycle(&cfg,AiMode::ExplicitAutonomous,&stats,&auto,now+121);
        assert!(expired.get("rules").unwrap().as_array().unwrap().is_empty());
        let off=autonomous_cycle(&cfg,AiMode::Disabled,&stats,&auto,now+1);
        assert!(off.get("rules").unwrap().as_array().unwrap().is_empty());
    }
    #[test]
    fn native_policy_contains_real_ad_domains_and_allowlist_overrides() {
        let mut cfg=default_config();
        if let Value::Object(ref mut m)=cfg {m.insert("allowlist".into(),Value::Array(vec![Value::String("safe.doubleclick.net".into())]));}
        let rendered=render_unbound_shield_conf(&cfg);
        assert!(rendered.contains("local-zone: \"doubleclick.net.\" always_nxdomain"));
        assert!(rendered.contains("local-zone: \"safe.doubleclick.net.\" transparent"));
    }
    #[test]
    fn allowlist_overrides_category_and_blocklist() {
        let mut cfg = default_config();
        if let Value::Object(ref mut m) = cfg {
            m.insert("allowlist".into(), Value::Array(vec![Value::String("ads-test.aegis.lab".into())]));
        }
        assert_eq!(evaluate_domain(&cfg, "ads-test.aegis.lab").get_str("decision"), Some("allow"));
        assert_eq!(evaluate_domain(&cfg, "tracker-test.aegis.lab").get_str("decision"), Some("block"));
    }

    #[test]
    fn ssrf_rejects_private_and_http_urls() {
        assert!(validate_source_url("http://example.com/list.txt").is_err());
        assert!(validate_source_url("https://127.0.0.1/list.txt").is_err());
        assert!(validate_source_url("https://192.168.0.1/list.txt").is_err());
        assert!(validate_source_url("https://169.254.169.254/latest").is_err());
        assert!(validate_source_url("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts").is_ok());
    }

    #[test]
    fn parses_hosts_plain_and_adblock_ignoring_cosmetic() {
        let sample = "# comment\n! adblock header\n0.0.0.0 bad-ads.example\n||tracker.example^\nexample.com##.ad-banner\nplain-bad.example\n";
        let out = parse_filter_list_lines(sample, 100);
        assert!(out.contains(&"bad-ads.example".to_string()));
        assert!(out.contains(&"tracker.example".to_string()));
        assert!(out.contains(&"plain-bad.example".to_string()));
        assert!(!out.iter().any(|x| x.contains("ad-banner")));
    }

    #[test]
    fn renders_valid_dnsmasq_nxdomain_conf() {
        let cfg = default_config();
        let conf = render_dnsmasq_shield_conf(&cfg);
        assert!(conf.contains("address=/ads-test.aegis.lab/"));
        assert!(!conf.contains("address=/adult-test.aegis.lab/"));
    }
}
