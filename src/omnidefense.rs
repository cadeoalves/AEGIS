//! AEGIS OmniDefense Engine (Phase 17.4).
//! Unifies Egress Shield (`inet aegis_egress`), Lateral Shield, Device Guardian,
//! Autonomous Containment, Entropy Engine (OS CSPRNG `/dev/urandom`),
//! Entropy Shield (`ACP` single-use server-verified challenges with replay guard),
//! and Integrity Guard (`AIGP` real SHA-256 binary/config hashing).
#![forbid(unsafe_code)]

use crate::active_defense::{is_protected_ip, validate_ip_or_cidr};
use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::Command;

pub const DEFAULT_OMNI_PATH: &str = "/var/lib/aegis/omnidefense/state.json";

/// Real OS CSPRNG bytes from `/dev/urandom` (never custom RNG!).
pub fn csprng_bytes(len: usize) -> Result<Vec<u8>, String> {
    let mut f = File::open("/dev/urandom").map_err(|e| format!("CSPRNG unavailable: {e}"))?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).map_err(|e| format!("CSPRNG read failed: {e}"))?;
    Ok(buf)
}

pub fn csprng_hex(num_bytes: usize) -> Result<String, String> {
    let bytes = csprng_bytes(num_bytes)?;
    let mut out = String::with_capacity(num_bytes * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

pub fn entropy_sources_status() -> Value {
    let urandom_ok = Path::new("/dev/urandom").exists() && csprng_bytes(16).is_ok();
    let tpm_ok = Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists();
    let hwrng_ok = Path::new("/dev/hwrng").exists();
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let rdrand = cpuinfo.split_whitespace().any(|w| w == "rdrand");
    let rdseed = cpuinfo.split_whitespace().any(|w| w == "rdseed");
    obj(vec![
        ("primary_source", Value::String("linux_csprng (/dev/urandom)".into())),
        ("primary_healthy", Value::Bool(urandom_ok)),
        ("tpm_2_0", Value::Bool(tpm_ok)),
        ("hwrng", Value::Bool(hwrng_ok)),
        ("cpu_rdrand", Value::Bool(rdrand)),
        ("cpu_rdseed", Value::Bool(rdseed)),
        ("note", Value::String("OS CSPRNG is always primary; supplementary sources never replace it.".into())),
    ])
}

/// Real SHA-256 checksum via `/usr/bin/sha256sum` (no custom crypto!).
pub fn sha256_file(path: &Path) -> Option<String> {
    let out = Command::new("sha256sum").arg(path).output().ok()?;
    if !out.status.success() { return None; }
    let s = String::from_utf8_lossy(&out.stdout);
    s.split_whitespace().next().map(|h| h.to_string())
}

pub fn integrity_check_json() -> Value {
    let targets = [
        "/usr/local/bin/aegis",
        "/usr/local/bin/aegis-fw-agent",
        "/usr/local/bin/aegis-protocol",
        "/usr/local/bin/aegis-updater",
        "/etc/aegis/protocols.toml",
        "/etc/aegis/version",
    ];
    let mut rows = Vec::new();
    let mut present_count = 0usize;
    for t in targets {
        let p = Path::new(t);
        if p.exists() {
            present_count += 1;
            let hash = sha256_file(p).unwrap_or_else(|| "error".into());
            rows.push(obj(vec![
                ("path", Value::String(t.into())),
                ("present", Value::Bool(true)),
                ("sha256", Value::String(hash)),
                ("status", Value::String("verified_present".into())),
            ]));
        } else {
            rows.push(obj(vec![
                ("path", Value::String(t.into())),
                ("present", Value::Bool(false)),
                ("sha256", Value::Null),
                ("status", Value::String("missing".into())),
            ]));
        }
    }
    let tpm = Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists();
    let uefi = Path::new("/sys/firmware/efi").exists();
    obj(vec![
        ("mode", Value::String(if tpm { "software_plus_tpm_detected".into() } else { "software_reported".into() })),
        ("hardware_attestation", Value::Bool(false)),
        ("tpm_present", Value::Bool(tpm)),
        ("uefi_present", Value::Bool(uefi)),
        ("files_checked", Value::Number(targets.len() as f64)),
        ("files_present", Value::Number(present_count as f64)),
        ("files", Value::Array(rows)),
        ("disclaimer", Value::String("Software-reported SHA-256 inventory; not hardware-backed measured boot attestation.".into())),
    ])
}

#[derive(Debug, Clone)]
pub struct ChallengeRecord {
    pub id: String,
    pub prompt: String,
    pub expected_answer: String,
    pub expires_at: u64,
    pub used: bool,
    pub attempts: u32,
}

#[derive(Debug, Clone)]
pub struct OmniDefenseState {
    pub egress_enabled: bool,
    pub egress_blocks: BTreeSet<String>,
    pub lateral_isolation_enabled: bool,
    pub containment_mode: String, // "monitor" | "advisory" | "assisted" | "limited_auto"
    pub quarantined_devices: Vec<Value>,
    pub deception_enabled: bool,
    pub active_challenges: BTreeMap<String, ChallengeRecord>,
    pub challenge_passed_count: u64,
    pub challenge_rejected_count: u64,
}

impl Default for OmniDefenseState {
    fn default() -> Self {
        Self {
            egress_enabled: true,
            egress_blocks: BTreeSet::new(),
            lateral_isolation_enabled: true,
            containment_mode: "assisted".into(),
            quarantined_devices: Vec::new(),
            deception_enabled: false,
            active_challenges: BTreeMap::new(),
            challenge_passed_count: 0,
            challenge_rejected_count: 0,
        }
    }
}

impl OmniDefenseState {
    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else { return Self::default(); };
        let Ok(v) = json::parse(&raw) else { return Self::default(); };
        let mut s = Self::default();
        if let Some(b) = v.get_bool("egress_enabled") { s.egress_enabled = b; }
        if let Some(Value::Array(arr)) = v.get("egress_blocks") {
            for item in arr {
                if let Some(ip) = item.as_str() { s.egress_blocks.insert(ip.to_string()); }
            }
        }
        if let Some(b) = v.get_bool("lateral_isolation_enabled") { s.lateral_isolation_enabled = b; }
        if let Some(m) = v.get_str("containment_mode") { s.containment_mode = m.into(); }
        if let Some(Value::Array(arr)) = v.get("quarantined_devices") { s.quarantined_devices = arr.clone(); }
        if let Some(b) = v.get_bool("deception_enabled") { s.deception_enabled = b; }
        if let Some(n) = v.get_u64("challenge_passed_count") { s.challenge_passed_count = n; }
        if let Some(n) = v.get_u64("challenge_rejected_count") { s.challenge_rejected_count = n; }
        if let Some(Value::Array(arr)) = v.get("active_challenges") {
            let now = now_epoch();
            for item in arr {
                let id = item.get_str("id").unwrap_or("").to_string();
                let prompt = item.get_str("prompt").unwrap_or("").to_string();
                let expected_answer = item.get_str("expected_answer").unwrap_or("").to_string();
                let expires_at = item.get_u64("expires_at").unwrap_or(0);
                let used = item.get_bool("used").unwrap_or(false);
                let attempts = item.get_u64("attempts").unwrap_or(0) as u32;
                if !id.is_empty() && now < expires_at.saturating_add(60) {
                    s.active_challenges.insert(id.clone(), ChallengeRecord {
                        id, prompt, expected_answer, expires_at, used, attempts,
                    });
                }
            }
        }
        s
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let blocks: Vec<Value> = self.egress_blocks.iter().map(|s| Value::String(s.clone())).collect();
        let now = now_epoch();
        let chals: Vec<Value> = self.active_challenges.values()
            .filter(|c| now < c.expires_at.saturating_add(60))
            .map(|c| obj(vec![
                ("id", Value::String(c.id.clone())),
                ("prompt", Value::String(c.prompt.clone())),
                ("expected_answer", Value::String(c.expected_answer.clone())),
                ("expires_at", Value::Number(c.expires_at as f64)),
                ("used", Value::Bool(c.used)),
                ("attempts", Value::Number(c.attempts as f64)),
            ])).collect();
        let data = obj(vec![
            ("egress_enabled", Value::Bool(self.egress_enabled)),
            ("egress_blocks", Value::Array(blocks)),
            ("lateral_isolation_enabled", Value::Bool(self.lateral_isolation_enabled)),
            ("containment_mode", Value::String(self.containment_mode.clone())),
            ("quarantined_devices", Value::Array(self.quarantined_devices.clone())),
            ("deception_enabled", Value::Bool(self.deception_enabled)),
            ("challenge_passed_count", Value::Number(self.challenge_passed_count as f64)),
            ("challenge_rejected_count", Value::Number(self.challenge_rejected_count as f64)),
            ("active_challenges", Value::Array(chals)),
        ]);
        atomic_write_file(path, data.to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| e.to_string())
    }

    pub fn add_egress_block(&mut self, dst: &str) -> Result<String, String> {
        let norm = validate_ip_or_cidr(dst)?;
        if is_protected_ip(&norm) {
            return Err("Refusing to block protected loopback/management IP on egress.".into());
        }
        self.egress_blocks.insert(norm.clone());
        Ok(norm)
    }

    pub fn remove_egress_block(&mut self, dst: &str) -> Result<(), String> {
        let norm = validate_ip_or_cidr(dst)?;
        if !self.egress_blocks.remove(&norm) {
            return Err(format!("Egress destination {norm} not found"));
        }
        Ok(())
    }

    pub fn quarantine_device(&mut self, ip: &str, reason: &str, ttl_secs: u64, actor: &str) -> Result<String, String> {
        let norm = validate_ip_or_cidr(ip)?;
        if is_protected_ip(&norm) {
            return Err("Refusing to quarantine protected loopback/management IP.".into());
        }
        let now = now_epoch();
        self.quarantined_devices.retain(|d| d.get_str("ip") != Some(norm.as_str()));
        self.quarantined_devices.push(obj(vec![
            ("ip", Value::String(norm.clone())),
            ("reason", Value::String(reason.into())),
            ("actor", Value::String(actor.into())),
            ("quarantined_at", Value::Number(now as f64)),
            ("expires_at", Value::Number((now + ttl_secs.clamp(60, 86400 * 7)) as f64)),
            ("status", Value::String("quarantined".into())),
        ]));
        Ok(norm)
    }

    pub fn release_device(&mut self, ip: &str) -> Result<(), String> {
        let norm = validate_ip_or_cidr(ip)?;
        let before = self.quarantined_devices.len();
        self.quarantined_devices.retain(|d| d.get_str("ip") != Some(norm.as_str()));
        if self.quarantined_devices.len() == before {
            return Err(format!("Device {norm} is not quarantined"));
        }
        Ok(())
    }

    /// Server-authoritative ACP challenge (single-use, expiring, CSPRNG-seeded).
    pub fn issue_challenge(&mut self, ttl_secs: u64) -> Result<Value, String> {
        let id = csprng_hex(12)?;
        let raw = csprng_bytes(3)?;
        let a = (raw[0] % 9) + 2;
        let b = (raw[1] % 9) + 2;
        let kind = raw[2] % 2;
        let (prompt, expected) = if kind == 0 {
            (format!("Sum sequence: {a} + {b}"), format!("{}", a as u16 + b as u16))
        } else {
            (format!("Spatial grid count: {a} rows × {b} cols"), format!("{}", a as u16 * b as u16))
        };
        let exp = now_epoch() + ttl_secs.clamp(30, 600);
        self.active_challenges.insert(id.clone(), ChallengeRecord {
            id: id.clone(), prompt: prompt.clone(), expected_answer: expected, expires_at: exp, used: false, attempts: 0,
        });
        if self.active_challenges.len() > 256 {
            let now = now_epoch();
            self.active_challenges.retain(|_, v| !v.used && now < v.expires_at);
        }
        Ok(obj(vec![
            ("challenge_id", Value::String(id)),
            ("protocol", Value::String("ACP/1.0".into())),
            ("prompt", Value::String(prompt)),
            ("expires_at", Value::Number(exp as f64)),
            ("single_use", Value::Bool(true)),
        ]))
    }

    pub fn verify_challenge(&mut self, id: &str, answer: &str) -> Result<Value, String> {
        let now = now_epoch();
        let Some(rec) = self.active_challenges.get_mut(id) else {
            self.challenge_rejected_count += 1;
            return Err("Unknown or purged challenge identifier".into());
        };
        if rec.used {
            self.challenge_rejected_count += 1;
            return Err("Challenge replay rejected (already consumed)".into());
        }
        if now >= rec.expires_at {
            rec.used = true;
            self.challenge_rejected_count += 1;
            return Err("Challenge expired".into());
        }
        rec.attempts += 1;
        if rec.attempts > 3 {
            rec.used = true;
            self.challenge_rejected_count += 1;
            return Err("Challenge attempt limit exceeded".into());
        }
        if answer.trim() == rec.expected_answer {
            rec.used = true;
            self.challenge_passed_count += 1;
            let token = csprng_hex(16)?;
            Ok(obj(vec![
                ("verified", Value::Bool(true)),
                ("protocol", Value::String("ACP/1.0".into())),
                ("grant_token", Value::String(token)),
                ("expires_in_secs", Value::Number(300.0)),
            ]))
        } else {
            self.challenge_rejected_count += 1;
            Err("Incorrect challenge response".into())
        }
    }

    pub fn render_egress_nft(&self) -> Result<String, String> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for ip in &self.egress_blocks {
            let n = validate_ip_or_cidr(ip)?;
            if is_protected_ip(&n) { continue; }
            if n.contains(':') { v6.push(n); } else { v4.push(n); }
        }
        let mut q4 = Vec::new();
        for d in &self.quarantined_devices {
            if let Some(ip) = d.get_str("ip") {
                if let Ok(n) = validate_ip_or_cidr(ip) {
                    if !is_protected_ip(&n) && !n.contains(':') { q4.push(n); }
                }
            }
        }
        let b4 = if v4.is_empty() { String::new() } else { format!("    elements = {{ {} }}\n", v4.join(", ")) };
        let b6 = if v6.is_empty() { String::new() } else { format!("    elements = {{ {} }}\n", v6.join(", ")) };
        let qb = if q4.is_empty() { String::new() } else { format!("    elements = {{ {} }}\n", q4.join(", ")) };
        Ok(format!(
            "table inet aegis_egress\n\
             delete table inet aegis_egress\n\
             table inet aegis_egress {{\n\
               set egress_block_v4 {{ type ipv4_addr; flags interval;\n{b4}  }}\n\
               set egress_block_v6 {{ type ipv6_addr; flags interval;\n{b6}  }}\n\
               set quarantine_v4 {{ type ipv4_addr; flags interval;\n{qb}  }}\n\
               chain forward_egress {{\n\
                 type filter hook forward priority -4; policy accept;\n\
                 ip daddr @egress_block_v4 counter drop comment \"aegis_egress_block_v4\"\n\
                 ip6 daddr @egress_block_v6 counter drop comment \"aegis_egress_block_v6\"\n\
                 ip saddr @quarantine_v4 ip daddr != 10.120.1.104 counter drop comment \"aegis_quarantine_iso\"\n\
               }}\n\
               chain output_appliance {{\n\
                 type filter hook output priority -4; policy accept;\n\
                 oifname \"lo\" accept\n\
                 ip daddr @egress_block_v4 counter drop comment \"aegis_app_egress_v4\"\n\
               }}\n\
             }}\n"
        ))
    }

    pub fn to_json(&self) -> Value {
        let blocks: Vec<Value> = self.egress_blocks.iter().map(|s| Value::String(s.clone())).collect();
        obj(vec![
            ("egress_enabled", Value::Bool(self.egress_enabled)),
            ("egress_table", Value::String("inet aegis_egress".into())),
            ("egress_blocks", Value::Array(blocks)),
            ("lateral_isolation_enabled", Value::Bool(self.lateral_isolation_enabled)),
            ("lateral_disclaimer", Value::String("Intra-VLAN switched traffic bypasses the firewall unless segmented via VLAN/ACL/NAC.".into())),
            ("containment_mode", Value::String(self.containment_mode.clone())),
            ("quarantined_devices", Value::Array(self.quarantined_devices.clone())),
            ("deception_enabled", Value::Bool(self.deception_enabled)),
            ("entropy", entropy_sources_status()),
            ("challenge_stats", obj(vec![
                ("active", Value::Number(self.active_challenges.values().filter(|c| !c.used).count() as f64)),
                ("passed", Value::Number(self.challenge_passed_count as f64)),
                ("rejected", Value::Number(self.challenge_rejected_count as f64)),
            ])),
            ("integrity", integrity_check_json()),
            ("file_guardian", obj(vec![
                ("status", Value::String("available_optional".into())),
                ("clamav_installed", Value::Bool(Command::new("which").arg("clamscan").output().map(|o| o.status.success()).unwrap_or(false))),
                ("yara_installed", Value::Bool(Command::new("which").arg("yara").output().map(|o| o.status.success()).unwrap_or(false))),
            ])),
            ("data_guardian", obj(vec![
                ("tls_interception", Value::Bool(false)),
                ("note", Value::String("TLS interception disabled by default; inspects metadata and authorized egress volume only.".into())),
            ])),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_quarantine_and_acp_challenge_replay_prevention() {
        let mut st = OmniDefenseState::default();
        assert!(st.add_egress_block("10.120.1.104").is_err());
        assert!(st.add_egress_block("198.51.100.25").is_ok());
        assert!(st.quarantine_device("10.120.1.55", "C2 beacon test", 300, "admin").is_ok());
        let nft = st.render_egress_nft().unwrap();
        assert!(nft.contains("198.51.100.25"));
        assert!(nft.contains("10.120.1.55"));
        assert!(nft.contains("table inet aegis_egress"));

        // ACP challenge single-use & replay rejection
        let ch = st.issue_challenge(60).unwrap();
        let id = ch.get_str("challenge_id").unwrap().to_string();
        let ans = st.active_challenges.get(&id).unwrap().expected_answer.clone();
        assert!(st.verify_challenge(&id, "999999").is_err());
        assert!(st.verify_challenge(&id, &ans).is_ok());
        assert!(st.verify_challenge(&id, &ans).is_err()); // replay blocked!
        assert!(csprng_hex(16).unwrap().len() == 32);
    }
}
