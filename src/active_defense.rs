//! AEGIS Active Defense Engine (Phase 17.3).
//! Autonomous & assisted threat response, persistent blacklist/whitelist,
//! real IP investigation, threat scoring, community feed schema (opt-in local),
//! and isolated `inet aegis_active_defense` nftables enforcement via `aegis-fw-agent`.
#![forbid(unsafe_code)]

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;

pub const DEFAULT_STATE_PATH: &str = "/var/lib/aegis/active_defense/state.json";
pub const PROTECTED_IPS: &[&str] = &["127.0.0.1", "::1", "10.120.1.104"];

pub fn validate_ip_or_cidr(input: &str) -> Result<String, String> {
    let s = input.trim();
    if s.is_empty() || s.len() > 49 || s.contains('\n') || s.contains(' ') {
        return Err("Endereço IP/CIDR inválido".into());
    }
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let addr: IpAddr = ip_part.parse().map_err(|_| format!("IP inválido: {ip_part}"))?;
        let prefix: u8 = prefix_part.parse().map_err(|_| format!("Prefixo inválido: {prefix_part}"))?;
        let max_p = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix == 0 || prefix > max_p {
            return Err(format!("Prefixo CIDR fora do intervalo (1..={max_p})"));
        }
        Ok(format!("{addr}/{prefix}"))
    } else {
        let addr: IpAddr = s.parse().map_err(|_| format!("IP inválido: {s}"))?;
        Ok(addr.to_string())
    }
}

pub fn is_protected_ip(ip_or_cidr: &str) -> bool {
    let base = ip_or_cidr.split('/').next().unwrap_or(ip_or_cidr);
    PROTECTED_IPS.iter().any(|p| *p == base)
}

#[derive(Debug, Clone)]
pub struct BlacklistEntry {
    pub ip: String,
    pub reason: String,
    pub category: String,
    pub source: String,
    pub score: u32,
    pub added_at: u64,
    pub expires_at: Option<u64>,
    pub added_by: String,
    pub hit_count: u64,
}

impl BlacklistEntry {
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at.map(|e| e > 0 && now >= e).unwrap_or(false)
    }

    pub fn to_json(&self, now: u64) -> Value {
        let remaining = self.expires_at.map(|e| e.saturating_sub(now));
        obj(vec![
            ("ip", Value::String(self.ip.clone())),
            ("reason", Value::String(self.reason.clone())),
            ("category", Value::String(self.category.clone())),
            ("source", Value::String(self.source.clone())),
            ("score", Value::Number(self.score as f64)),
            ("added_at", Value::Number(self.added_at as f64)),
            ("expires_at", self.expires_at.map(|e| Value::Number(e as f64)).unwrap_or(Value::Null)),
            ("remaining_secs", remaining.map(|r| Value::Number(r as f64)).unwrap_or(Value::Null)),
            ("added_by", Value::String(self.added_by.clone())),
            ("hit_count", Value::Number(self.hit_count as f64)),
            ("status", Value::String(if self.is_expired(now) { "expired".into() } else { "active".into() })),
        ])
    }

    fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            ip: v.get_str("ip")?.to_string(),
            reason: v.get_str("reason").unwrap_or("").to_string(),
            category: v.get_str("category").unwrap_or("manual").to_string(),
            source: v.get_str("source").unwrap_or("admin").to_string(),
            score: v.get_u64("score").unwrap_or(80) as u32,
            added_at: v.get_u64("added_at").unwrap_or(0),
            expires_at: v.get_u64("expires_at"),
            added_by: v.get_str("added_by").unwrap_or("system").to_string(),
            hit_count: v.get_u64("hit_count").unwrap_or(0),
        })
    }
}

#[derive(Debug, Clone)]
pub struct WhitelistEntry {
    pub ip: String,
    pub label: String,
    pub added_at: u64,
    pub added_by: String,
}

impl WhitelistEntry {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("ip", Value::String(self.ip.clone())),
            ("label", Value::String(self.label.clone())),
            ("added_at", Value::Number(self.added_at as f64)),
            ("added_by", Value::String(self.added_by.clone())),
            ("protected", Value::Bool(is_protected_ip(&self.ip))),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct ResponsePolicy {
    pub id: String,
    pub name: String,
    pub category: String,
    pub score_threshold: u32,
    pub duration_secs: u64,
    pub action: String,
    pub enabled: bool,
}

impl ResponsePolicy {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("name", Value::String(self.name.clone())),
            ("category", Value::String(self.category.clone())),
            ("score_threshold", Value::Number(self.score_threshold as f64)),
            ("duration_secs", Value::Number(self.duration_secs as f64)),
            ("action", Value::String(self.action.clone())),
            ("enabled", Value::Bool(self.enabled)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct ActiveDefenseState {
    pub enabled: bool,
    pub mode: String,
    pub score_threshold: u32,
    pub default_ttl_secs: u64,
    pub community_feed_opt_in: bool,
    pub nft_synced_at: Option<u64>,
    pub nft_last_status: String,
    pub blacklist: Vec<BlacklistEntry>,
    pub whitelist: Vec<WhitelistEntry>,
    pub policies: Vec<ResponsePolicy>,
    pub history: Vec<Value>,
}

impl Default for ActiveDefenseState {
    fn default() -> Self {
        let now = now_epoch();
        Self {
            enabled: true,
            mode: "assisted".into(),
            score_threshold: 70,
            default_ttl_secs: 3600,
            community_feed_opt_in: false,
            nft_synced_at: None,
            nft_last_status: "not_synced".into(),
            blacklist: Vec::new(),
            whitelist: vec![
                WhitelistEntry { ip: "127.0.0.1".into(), label: "Loopback IPv4".into(), added_at: now, added_by: "system".into() },
                WhitelistEntry { ip: "::1".into(), label: "Loopback IPv6".into(), added_at: now, added_by: "system".into() },
                WhitelistEntry { ip: "10.120.1.104".into(), label: "Web Admin Appliance".into(), added_at: now, added_by: "system".into() },
            ],
            policies: vec![
                ResponsePolicy { id: "brute_force".into(), name: "Força Bruta Administrativa".into(), category: "auth_brute_force".into(), score_threshold: 65, duration_secs: 3600, action: "block".into(), enabled: true },
                ResponsePolicy { id: "port_scan".into(), name: "Varredura de Portas / Recon".into(), category: "port_scan".into(), score_threshold: 75, duration_secs: 1800, action: "alert".into(), enabled: true },
                ResponsePolicy { id: "prompt_inj".into(), name: "Tentativa de Prompt Injection IA".into(), category: "ai_injection".into(), score_threshold: 80, duration_secs: 7200, action: "alert".into(), enabled: true },
                ResponsePolicy { id: "ids_high".into(), name: "Alerta IDS Severidade Alta".into(), category: "ids_alert".into(), score_threshold: 70, duration_secs: 3600, action: "block".into(), enabled: true },
            ],
            history: Vec::new(),
        }
    }
}

impl ActiveDefenseState {
    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(v) = json::parse(&raw) else {
            return Self::default();
        };
        let mut st = Self::default();
        if let Some(b) = v.get_bool("enabled") { st.enabled = b; }
        if let Some(m) = v.get_str("mode") { st.mode = m.into(); }
        if let Some(t) = v.get_u64("score_threshold") { st.score_threshold = t.clamp(10, 100) as u32; }
        if let Some(d) = v.get_u64("default_ttl_secs") { st.default_ttl_secs = d.clamp(60, 86400 * 30); }
        if let Some(c) = v.get_bool("community_feed_opt_in") { st.community_feed_opt_in = c; }
        st.nft_synced_at = v.get_u64("nft_synced_at");
        if let Some(s) = v.get_str("nft_last_status") { st.nft_last_status = s.into(); }
        if let Some(Value::Array(arr)) = v.get("blacklist") {
            st.blacklist = arr.iter().filter_map(BlacklistEntry::from_json).collect();
        }
        if let Some(Value::Array(arr)) = v.get("whitelist") {
            let parsed: Vec<WhitelistEntry> = arr.iter().filter_map(|w| {
                Some(WhitelistEntry {
                    ip: w.get_str("ip")?.to_string(),
                    label: w.get_str("label").unwrap_or("").to_string(),
                    added_at: w.get_u64("added_at").unwrap_or(0),
                    added_by: w.get_str("added_by").unwrap_or("admin").to_string(),
                })
            }).collect();
            if !parsed.is_empty() { st.whitelist = parsed; }
        }
        if let Some(Value::Array(arr)) = v.get("policies") {
            let parsed: Vec<ResponsePolicy> = arr.iter().filter_map(|p| {
                Some(ResponsePolicy {
                    id: p.get_str("id")?.to_string(),
                    name: p.get_str("name").unwrap_or("").to_string(),
                    category: p.get_str("category").unwrap_or("general").to_string(),
                    score_threshold: p.get_u64("score_threshold").unwrap_or(70) as u32,
                    duration_secs: p.get_u64("duration_secs").unwrap_or(3600),
                    action: p.get_str("action").unwrap_or("alert").to_string(),
                    enabled: p.get_bool("enabled").unwrap_or(true),
                })
            }).collect();
            if !parsed.is_empty() { st.policies = parsed; }
        }
        if let Some(Value::Array(arr)) = v.get("history") {
            st.history = arr.iter().rev().take(200).cloned().collect::<Vec<_>>().into_iter().rev().collect();
        }
        st
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let now = now_epoch();
        let data = obj(vec![
            ("enabled", Value::Bool(self.enabled)),
            ("mode", Value::String(self.mode.clone())),
            ("score_threshold", Value::Number(self.score_threshold as f64)),
            ("default_ttl_secs", Value::Number(self.default_ttl_secs as f64)),
            ("community_feed_opt_in", Value::Bool(self.community_feed_opt_in)),
            ("nft_synced_at", self.nft_synced_at.map(|t| Value::Number(t as f64)).unwrap_or(Value::Null)),
            ("nft_last_status", Value::String(self.nft_last_status.clone())),
            ("blacklist", Value::Array(self.blacklist.iter().map(|b| b.to_json(now)).collect())),
            ("whitelist", Value::Array(self.whitelist.iter().map(|w| w.to_json()).collect())),
            ("policies", Value::Array(self.policies.iter().map(|p| p.to_json()).collect())),
            ("history", Value::Array(self.history.clone())),
        ]);
        atomic_write_file(path, data.to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| e.to_string())
    }

    pub fn is_whitelisted(&self, ip: &str) -> bool {
        if is_protected_ip(ip) {
            return true;
        }
        let base = ip.split('/').next().unwrap_or(ip);
        self.whitelist.iter().any(|w| w.ip == ip || w.ip == base)
    }

    pub fn push_history(&mut self, actor: &str, action: &str, target: &str, result: &str, detail: &str) {
        self.history.push(obj(vec![
            ("ts", Value::Number(now_epoch() as f64)),
            ("actor", Value::String(actor.into())),
            ("action", Value::String(action.into())),
            ("target", Value::String(target.into())),
            ("result", Value::String(result.into())),
            ("detail", Value::String(detail.into())),
        ]));
        if self.history.len() > 200 {
            let drain = self.history.len() - 200;
            self.history.drain(0..drain);
        }
    }

    pub fn block_ip(
        &mut self,
        ip: &str,
        reason: &str,
        category: &str,
        source: &str,
        score: u32,
        ttl_secs: Option<u64>,
        actor: &str,
    ) -> Result<String, String> {
        let norm = validate_ip_or_cidr(ip)?;
        if self.is_whitelisted(&norm) {
            return Err(format!("Bloqueio recusado: {norm} está na whitelist ou é endereço protegido."));
        }
        let now = now_epoch();
        let expires_at = ttl_secs.and_then(|t| if t == 0 { None } else { Some(now + t) });
        if let Some(existing) = self.blacklist.iter_mut().find(|e| e.ip == norm) {
            existing.reason = reason.into();
            existing.category = category.into();
            existing.source = source.into();
            existing.score = score.clamp(1, 100);
            existing.expires_at = expires_at;
            existing.added_by = actor.into();
            existing.added_at = now;
        } else {
            self.blacklist.push(BlacklistEntry {
                ip: norm.clone(),
                reason: reason.into(),
                category: category.into(),
                source: source.into(),
                score: score.clamp(1, 100),
                added_at: now,
                expires_at,
                added_by: actor.into(),
                hit_count: 0,
            });
        }
        self.push_history(actor, "block_ip", &norm, "ok", reason);
        Ok(norm)
    }

    pub fn unblock_ip(&mut self, ip: &str, actor: &str) -> Result<(), String> {
        let norm = validate_ip_or_cidr(ip)?;
        let before = self.blacklist.len();
        self.blacklist.retain(|e| e.ip != norm);
        if self.blacklist.len() == before {
            return Err(format!("IP {norm} não encontrado na blacklist"));
        }
        self.push_history(actor, "unblock_ip", &norm, "ok", "Removido manualmente");
        Ok(())
    }

    pub fn add_whitelist(&mut self, ip: &str, label: &str, actor: &str) -> Result<String, String> {
        let norm = validate_ip_or_cidr(ip)?;
        if let Some(w) = self.whitelist.iter_mut().find(|e| e.ip == norm) {
            w.label = label.into();
        } else {
            self.whitelist.push(WhitelistEntry {
                ip: norm.clone(),
                label: label.into(),
                added_at: now_epoch(),
                added_by: actor.into(),
            });
        }
        self.blacklist.retain(|e| e.ip != norm);
        self.push_history(actor, "whitelist_add", &norm, "ok", label);
        Ok(norm)
    }

    pub fn remove_whitelist(&mut self, ip: &str, actor: &str) -> Result<(), String> {
        let norm = validate_ip_or_cidr(ip)?;
        if is_protected_ip(&norm) {
            return Err("Endereço protegido do appliance não pode ser removido da whitelist.".into());
        }
        let before = self.whitelist.len();
        self.whitelist.retain(|e| e.ip != norm);
        if self.whitelist.len() == before {
            return Err(format!("IP {norm} não encontrado na whitelist"));
        }
        self.push_history(actor, "whitelist_remove", &norm, "ok", "Removido da whitelist");
        Ok(())
    }

    pub fn active_v4_v6(&self, now: u64) -> (Vec<String>, Vec<String>) {
        let mut v4 = BTreeSet::new();
        let mut v6 = BTreeSet::new();
        for e in &self.blacklist {
            if !e.is_expired(now) && !self.is_whitelisted(&e.ip) {
                if e.ip.contains(':') { v6.insert(e.ip.clone()); } else { v4.insert(e.ip.clone()); }
            }
        }
        (v4.into_iter().collect(), v6.into_iter().collect())
    }

    pub fn collect_real_threats(audit_path: &Path, eve_path: &Path) -> Vec<Value> {
        let mut events: Vec<Value> = Vec::new();
        if let Ok(raw) = fs::read_to_string(audit_path) {
            for line in raw.lines().rev().take(300) {
                if let Ok(v) = json::parse(line) {
                    let result = v.get_str("result").unwrap_or("");
                    let action = v.get_str("action").unwrap_or("");
                    let is_threat = matches!(result, "denied" | "blocked" | "blocked_injection" | "invalid" | "failed")
                        || action == "rejected_op"
                        || (action == "login" && result != "ok");
                    if is_threat {
                        let cat = if action == "ai_chat" || result == "blocked_injection" {
                            "ai_injection"
                        } else if action == "rejected_op" {
                            "ipc_violation"
                        } else {
                            "auth_brute_force"
                        };
                        let score = if cat == "ipc_violation" { 90 } else if cat == "ai_injection" { 82 } else { 55 };
                        events.push(obj(vec![
                            ("ts", v.get("ts").cloned().unwrap_or(Value::Number(0.0))),
                            ("source", Value::String("audit".into())),
                            ("ip", Value::String(v.get_str("actor").unwrap_or("local").into())),
                            ("category", Value::String(cat.into())),
                            ("service", Value::String(v.get_str("target").unwrap_or("aegis-web").into())),
                            ("action", Value::String(result.into())),
                            ("score", Value::Number(score as f64)),
                            ("detail", Value::String(v.get_str("detail").unwrap_or("").into())),
                        ]));
                    }
                }
            }
        }
        if let Ok(raw) = fs::read_to_string(eve_path) {
            for line in raw.lines().rev().take(200) {
                if let Ok(v) = json::parse(line) {
                    if v.get_str("event_type") == Some("alert") {
                        let sev = v.get("alert").and_then(|a| a.get_u64("severity")).unwrap_or(3);
                        let score = match sev { 1 => 92, 2 => 75, _ => 50 };
                        let sig = v.get("alert").and_then(|a| a.get_str("signature")).unwrap_or("Suricata alert");
                        events.push(obj(vec![
                            ("ts", Value::String(v.get_str("timestamp").unwrap_or("").into())),
                            ("source", Value::String("suricata".into())),
                            ("ip", Value::String(v.get_str("src_ip").unwrap_or("").into())),
                            ("category", Value::String("ids_alert".into())),
                            ("service", Value::String(v.get_str("app_proto").unwrap_or("network").into())),
                            ("action", Value::String(v.get("alert").and_then(|a| a.get_str("action")).unwrap_or("allowed").into())),
                            ("score", Value::Number(score as f64)),
                            ("detail", Value::String(sig.into())),
                        ]));
                    }
                }
            }
        }
        events
    }

    pub fn investigate_ip(&self, ip_raw: &str, audit_path: &Path, eve_path: &Path) -> Result<Value, String> {
        let ip = validate_ip_or_cidr(ip_raw)?;
        let now = now_epoch();
        let bl = self.blacklist.iter().find(|e| e.ip == ip).map(|e| e.to_json(now)).unwrap_or(Value::Null);
        let wl = self.is_whitelisted(&ip);
        let threats: Vec<Value> = Self::collect_real_threats(audit_path, eve_path)
            .into_iter()
            .filter(|ev| ev.get_str("ip") == Some(ip.as_str()))
            .collect();
        let max_threat_score = threats.iter().filter_map(|e| e.get_u64("score")).max().unwrap_or(0) as u32;
        let bl_score = self.blacklist.iter().find(|e| e.ip == ip && !e.is_expired(now)).map(|e| e.score).unwrap_or(0);
        let score = max_threat_score.max(bl_score);
        let recommendation = if wl {
            "Endereço protegido/whitelist — não bloquear."
        } else if bl_score > 0 {
            "Já bloqueado na blacklist ativa."
        } else if score >= self.score_threshold {
            "Acima do limiar de ameaça — bloqueio temporário recomendado."
        } else if !threats.is_empty() {
            "Atividade suspeita registrada — monitorar reincidência."
        } else {
            "Nenhuma evidência local de ameaça registrada para este IP."
        };
        Ok(obj(vec![
            ("ip", Value::String(ip)),
            ("whitelisted", Value::Bool(wl)),
            ("blacklist_entry", bl),
            ("threat_score", Value::Number(score as f64)),
            ("events_found", Value::Number(threats.len() as f64)),
            ("events", Value::Array(threats)),
            ("recommendation", Value::String(recommendation.into())),
            ("external_reputation", Value::String("offline_on_premises".into())),
        ]))
    }

    pub fn to_json(&self, audit_path: &Path, eve_path: &Path) -> Value {
        let now = now_epoch();
        let (v4, v6) = self.active_v4_v6(now);
        let threats = Self::collect_real_threats(audit_path, eve_path);
        let mut cat_counts: BTreeMap<String, u64> = BTreeMap::new();
        for t in &threats {
            let c = t.get_str("category").unwrap_or("other").to_string();
            *cat_counts.entry(c).or_insert(0) += 1;
        }
        let mut active_blocks = 0u64;
        for b in &self.blacklist {
            if !b.is_expired(now) { active_blocks += 1; }
        }
        let categories: Vec<Value> = cat_counts.into_iter().map(|(k, v)| obj(vec![
            ("category", Value::String(k)),
            ("count", Value::Number(v as f64)),
        ])).collect();
        obj(vec![
            ("enabled", Value::Bool(self.enabled)),
            ("mode", Value::String(self.mode.clone())),
            ("score_threshold", Value::Number(self.score_threshold as f64)),
            ("default_ttl_secs", Value::Number(self.default_ttl_secs as f64)),
            ("community_feed_opt_in", Value::Bool(self.community_feed_opt_in)),
            ("nft_table", Value::String("inet aegis_active_defense".into())),
            ("nft_synced_at", self.nft_synced_at.map(|t| Value::Number(t as f64)).unwrap_or(Value::Null)),
            ("nft_last_status", Value::String(self.nft_last_status.clone())),
            ("active_blocks", Value::Number(active_blocks as f64)),
            ("active_v4_count", Value::Number(v4.len() as f64)),
            ("active_v6_count", Value::Number(v6.len() as f64)),
            ("threats_count", Value::Number(threats.len() as f64)),
            ("categories", Value::Array(categories)),
            ("blacklist", Value::Array(self.blacklist.iter().map(|b| b.to_json(now)).collect())),
            ("whitelist", Value::Array(self.whitelist.iter().map(|w| w.to_json()).collect())),
            ("policies", Value::Array(self.policies.iter().map(|p| p.to_json()).collect())),
            ("threats", Value::Array(threats)),
            ("history", Value::Array(self.history.iter().rev().take(100).cloned().collect())),
            ("suricata_eve_present", Value::Bool(eve_path.exists())),
            ("open_threat_network", obj(vec![
                ("status", Value::String(if self.community_feed_opt_in { "opt_in_local_only".into() } else { "disabled_default".into() })),
                ("sharing_enabled", Value::Bool(false)),
                ("note", Value::String("Compartilhamento comunitário desativado por padrão (On-Premises First).".into())),
            ])),
        ])
    }
}

pub fn render_nft_ruleset(v4: &[String], v6: &[String]) -> Result<String, String> {
    let mut clean_v4 = Vec::new();
    for ip in v4 {
        let n = validate_ip_or_cidr(ip)?;
        if is_protected_ip(&n) || n.contains(':') { continue; }
        clean_v4.push(n);
    }
    let mut clean_v6 = Vec::new();
    for ip in v6 {
        let n = validate_ip_or_cidr(ip)?;
        if is_protected_ip(&n) || !n.contains(':') { continue; }
        clean_v6.push(n);
    }
    let v4_block = if clean_v4.is_empty() {
        String::new()
    } else {
        format!("    elements = {{ {} }}\n", clean_v4.join(", "))
    };
    let v6_block = if clean_v6.is_empty() {
        String::new()
    } else {
        format!("    elements = {{ {} }}\n", clean_v6.join(", "))
    };
    Ok(format!(
        "table inet aegis_active_defense\n\
         delete table inet aegis_active_defense\n\
         table inet aegis_active_defense {{\n\
           set blacklist_v4 {{\n\
             type ipv4_addr\n\
             flags interval\n\
         {v4_block}  }}\n\
           set blacklist_v6 {{\n\
             type ipv6_addr\n\
             flags interval\n\
         {v6_block}  }}\n\
           chain input_guard {{\n\
             type filter hook input priority -5; policy accept;\n\
             iifname \"lo\" accept\n\
             ip saddr @blacklist_v4 counter drop comment \"aegis_ad_block_v4\"\n\
             ip6 saddr @blacklist_v6 counter drop comment \"aegis_ad_block_v6\"\n\
           }}\n\
         }}\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ips_and_refuses_protected_block() {
        assert_eq!(validate_ip_or_cidr("203.0.113.10").unwrap(), "203.0.113.10");
        assert_eq!(validate_ip_or_cidr("203.0.113.0/24").unwrap(), "203.0.113.0/24");
        assert!(validate_ip_or_cidr("1.2.3.4; rm -rf /").is_err());
        assert!(validate_ip_or_cidr("0.0.0.0/0").is_err());

        let mut st = ActiveDefenseState::default();
        assert!(st.block_ip("10.120.1.104", "test", "manual", "admin", 90, Some(60), "admin").is_err());
        assert!(st.block_ip("127.0.0.1", "test", "manual", "admin", 90, Some(60), "admin").is_err());
        st.block_ip("203.0.113.42", "Brute force", "auth_brute_force", "admin", 85, Some(3600), "admin").unwrap();
        let (v4, v6) = st.active_v4_v6(now_epoch());
        assert_eq!(v4, vec!["203.0.113.42"]);
        assert!(v6.is_empty());
        let nft = render_nft_ruleset(&v4, &v6).unwrap();
        assert!(nft.contains("203.0.113.42"));
        assert!(nft.contains("table inet aegis_active_defense"));
        assert!(nft.contains("counter drop"));
    }
}
