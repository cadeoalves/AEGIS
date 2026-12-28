//! Identity, Argon2id password hashing (delegated to the system `argon2` binary,
//! never custom cryptography), CSPRNG sessions with configurable idle and
//! absolute lifetimes, session inventory/revocation, CSRF tokens, sliding-window
//! rate limiting, and RBAC.

use crate::json::{self, obj, Value};
use crate::store::atomic_write_file;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SESSION_TTL_SECS: u64 = 3600 * 8;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 1800;
pub const DEFAULT_WARNING_SECS: u64 = 120;
pub const DEFAULT_MAX_CONCURRENT_SESSIONS: usize = 5;
pub const RATE_WINDOW_SECS: u64 = 60;
pub const RATE_MAX_ATTEMPTS: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Administrator,
    NetworkOperator,
    SecurityAuditor,
    ReadOnly,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Administrator => "Administrator",
            Role::NetworkOperator => "NetworkOperator",
            Role::SecurityAuditor => "SecurityAuditor",
            Role::ReadOnly => "ReadOnly",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Administrator" => Some(Role::Administrator),
            "NetworkOperator" => Some(Role::NetworkOperator),
            "SecurityAuditor" => Some(Role::SecurityAuditor),
            "ReadOnly" => Some(Role::ReadOnly),
            _ => None,
        }
    }

    pub fn can_write_firewall(self) -> bool {
        matches!(self, Role::Administrator | Role::NetworkOperator)
    }

    pub fn can_manage_users(self) -> bool {
        matches!(self, Role::Administrator)
    }

    pub fn can_manage_ai(self) -> bool {
        matches!(self, Role::Administrator)
    }

    pub fn can_read_audit(self) -> bool {
        matches!(
            self,
            Role::Administrator | Role::SecurityAuditor | Role::ReadOnly
        )
    }

    pub fn can_manage_dns(self) -> bool {
        matches!(self, Role::Administrator | Role::NetworkOperator)
    }
}

#[derive(Debug, Clone)]
pub struct SessionPolicy {
    pub idle_timeout_secs: u64,
    pub absolute_lifetime_secs: u64,
    pub warning_secs: u64,
    pub max_concurrent_sessions: usize,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
            absolute_lifetime_secs: SESSION_TTL_SECS,
            warning_secs: DEFAULT_WARNING_SECS,
            max_concurrent_sessions: DEFAULT_MAX_CONCURRENT_SESSIONS,
        }
    }
}

impl SessionPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.idle_timeout_secs < 60 || self.idle_timeout_secs > 86400 {
            return Err("idle_timeout_secs must be between 60 and 86400".into());
        }
        if self.absolute_lifetime_secs < 300 || self.absolute_lifetime_secs > 604800 {
            return Err("absolute_lifetime_secs must be between 300 and 604800".into());
        }
        if self.idle_timeout_secs > self.absolute_lifetime_secs {
            return Err("idle_timeout_secs cannot exceed absolute_lifetime_secs".into());
        }
        if self.warning_secs < 15 || self.warning_secs > 600 {
            return Err("warning_secs must be between 15 and 600".into());
        }
        if self.max_concurrent_sessions < 1 || self.max_concurrent_sessions > 50 {
            return Err("max_concurrent_sessions must be between 1 and 50".into());
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("idle_timeout_secs", Value::Number(self.idle_timeout_secs as f64)),
            ("absolute_lifetime_secs", Value::Number(self.absolute_lifetime_secs as f64)),
            ("warning_secs", Value::Number(self.warning_secs as f64)),
            ("max_concurrent_sessions", Value::Number(self.max_concurrent_sessions as f64)),
        ])
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let def = Self::default();
        let p = Self {
            idle_timeout_secs: v.get_u64("idle_timeout_secs").unwrap_or(def.idle_timeout_secs),
            absolute_lifetime_secs: v.get_u64("absolute_lifetime_secs").unwrap_or(def.absolute_lifetime_secs),
            warning_secs: v.get_u64("warning_secs").unwrap_or(def.warning_secs),
            max_concurrent_sessions: v.get_u64("max_concurrent_sessions").unwrap_or(def.max_concurrent_sessions as u64) as usize,
        };
        p.validate()?;
        Ok(p)
    }
}

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub username: String,
    pub role: Role,
    pub password_hash: String,
    pub salt_hex: String,
    pub created_at: u64,
    pub disabled: bool,
    pub mfa_enabled: bool,
    pub mfa_secret: String,
    pub mfa_last_step: u64,
    pub mfa_recovery_hashes: Vec<String>,
}

#[derive(Debug, Clone)]
struct PendingMfa {
    username: String,
    expires_at: u64,
    client_ip: String,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub token: String,
    pub session_id: String,
    pub csrf: String,
    pub username: String,
    pub role: Role,
    pub created_at: u64,
    pub last_activity_at: u64,
    pub idle_expires_at: u64,
    pub expires_at: u64,
    pub client_ip: String,
}

impl Session {
    pub fn effective_expiry(&self) -> u64 {
        self.idle_expires_at.min(self.expires_at)
    }
}

pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn csprng_hex(num_bytes: usize) -> Result<String, String> {
    let mut f = File::open("/dev/urandom").map_err(|e| format!("CSPRNG open failed: {e}"))?;
    let mut buf = vec![0u8; num_bytes];
    f.read_exact(&mut buf)
        .map_err(|e| format!("CSPRNG read failed: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Hash a password with Argon2id using the real system `argon2` CLI.
/// Returns Err if `argon2` is not installed (no insecure custom hash fallback).
pub fn hash_password_argon2id(password: &str, salt: &str) -> Result<String, String> {
    if password.len() < 10 {
        return Err("password must be at least 10 characters".into());
    }
    if salt.len() < 8 {
        return Err("salt must be at least 8 bytes".into());
    }
    let mut child = Command::new("argon2")
        .args([salt, "-id", "-t", "3", "-m", "16", "-p", "1", "-e"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("argon2 utility unavailable: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("argon2 stdin unavailable")?
        .write_all(password.as_bytes())
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "argon2 failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let encoded = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !encoded.starts_with("$argon2id$") {
        return Err("unexpected argon2 output format".into());
    }
    Ok(encoded)
}

pub fn verify_password_argon2id(password: &str, salt: &str, expected_hash: &str) -> Result<bool, String> {
    if password.is_empty() {
        return Ok(false);
    }
    let mut child = Command::new("argon2")
        .args([salt, "-id", "-t", "3", "-m", "16", "-p", "1", "-e"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("argon2 utility unavailable: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("argon2 stdin unavailable")?
        .write_all(password.as_bytes())
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Ok(false);
    }
    let computed = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(constant_time_eq(computed.as_bytes(), expected_hash.as_bytes()))
}

pub struct AuthManager {
    users_path: PathBuf,
    policy_path: PathBuf,
    session_policy: SessionPolicy,
    users: BTreeMap<String, UserRecord>,
    sessions: BTreeMap<String, Session>,
    pending_mfa: BTreeMap<String, PendingMfa>,
    rate_limits: BTreeMap<String, Vec<u64>>,
}

impl AuthManager {
    pub fn load(data_dir: impl Into<PathBuf>) -> Self {
        let dir = data_dir.into();
        let users_path = dir.join("users.json");
        let policy_path = dir.join("session_policy.json");
        let mut users = BTreeMap::new();
        if let Ok(raw) = fs::read_to_string(&users_path) {
            if let Ok(Value::Array(items)) = json::parse(&raw) {
                for item in items {
                    if let (Some(u), Some(r), Some(h), Some(s)) = (
                        item.get_str("username"),
                        item.get_str("role").and_then(Role::parse),
                        item.get_str("password_hash"),
                        item.get_str("salt_hex"),
                    ) {
                        let rec_hashes = item
                            .get("mfa_recovery_hashes")
                            .and_then(|v| v.as_array())
                            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                            .unwrap_or_default();
                        users.insert(
                            u.to_string(),
                            UserRecord {
                                username: u.to_string(),
                                role: r,
                                password_hash: h.to_string(),
                                salt_hex: s.to_string(),
                                created_at: item.get_u64("created_at").unwrap_or(0),
                                disabled: item.get_bool("disabled").unwrap_or(false),
                                mfa_enabled: item.get_bool("mfa_enabled").unwrap_or(false),
                                mfa_secret: item.get_str("mfa_secret").unwrap_or("").to_string(),
                                mfa_last_step: item.get_u64("mfa_last_step").unwrap_or(0),
                                mfa_recovery_hashes: rec_hashes,
                            },
                        );
                    }
                }
            }
        }
        let session_policy = fs::read_to_string(&policy_path)
            .ok()
            .and_then(|s| json::parse(&s).ok())
            .and_then(|v| SessionPolicy::from_json(&v).ok())
            .unwrap_or_default();
        Self {
            users_path,
            policy_path,
            session_policy,
            users,
            sessions: BTreeMap::new(),
            pending_mfa: BTreeMap::new(),
            rate_limits: BTreeMap::new(),
        }
    }

    pub fn get_session_policy(&self) -> SessionPolicy {
        self.session_policy.clone()
    }

    pub fn set_session_policy(&mut self, policy: SessionPolicy) -> Result<SessionPolicy, String> {
        policy.validate()?;
        atomic_write_file(
            &self.policy_path,
            policy.to_json().to_json_string().as_bytes(),
            Some(0o600),
        )
        .map_err(|e| e.to_string())?;
        self.session_policy = policy.clone();
        // Tighten active sessions immediately if timeouts decreased.
        let now = now_epoch();
        for s in self.sessions.values_mut() {
            let max_abs = s.created_at + policy.absolute_lifetime_secs;
            if s.expires_at > max_abs {
                s.expires_at = max_abs;
            }
            let max_idle = s.last_activity_at + policy.idle_timeout_secs;
            if s.idle_expires_at > max_idle {
                s.idle_expires_at = max_idle;
            }
        }
        self.sessions.retain(|_, s| s.effective_expiry() > now);
        Ok(policy)
    }

    pub fn needs_setup(&self) -> bool {
        self.users.is_empty()
    }

    fn persist_users(&self) -> Result<(), String> {
        let arr: Vec<Value> = self
            .users
            .values()
            .map(|u| {
                obj(vec![
                    ("username", Value::String(u.username.clone())),
                    ("role", Value::String(u.role.as_str().into())),
                    ("password_hash", Value::String(u.password_hash.clone())),
                    ("salt_hex", Value::String(u.salt_hex.clone())),
                    ("created_at", Value::Number(u.created_at as f64)),
                    ("disabled", Value::Bool(u.disabled)),
                    ("mfa_enabled", Value::Bool(u.mfa_enabled)),
                    ("mfa_secret", Value::String(u.mfa_secret.clone())),
                    ("mfa_last_step", Value::Number(u.mfa_last_step as f64)),
                    (
                        "mfa_recovery_hashes",
                        Value::Array(u.mfa_recovery_hashes.iter().cloned().map(Value::String).collect()),
                    ),
                ])
            })
            .collect();
        let preserved_owner = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                fs::metadata(&self.users_path)
                    .ok()
                    .map(|m| (m.uid(), m.gid()))
                    .or_else(|| {
                        self.users_path
                            .parent()
                            .and_then(|p| fs::metadata(p).ok())
                            .filter(|m| m.uid() != 0 || m.gid() != 0)
                            .map(|m| (m.uid(), m.gid()))
                    })
                    .or_else(|| {
                        fs::read_to_string("/etc/passwd").ok().and_then(|pw| {
                            pw.lines().find_map(|l| {
                                let cols: Vec<&str> = l.split(':').collect();
                                if cols.len() >= 4 && cols[0] == "aegis" {
                                    Some((cols[2].parse().ok()?, cols[3].parse().ok()?))
                                } else {
                                    None
                                }
                            })
                        })
                    })
            }
            #[cfg(not(unix))]
            {
                None::<(u32, u32)>
            }
        };
        atomic_write_file(
            &self.users_path,
            Value::Array(arr).to_json_string().as_bytes(),
            Some(0o600),
        )
        .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        if let Some((uid, gid)) = preserved_owner {
            let _ = std::os::unix::fs::chown(&self.users_path, Some(uid), Some(gid));
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.users_path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn validate_username(u: &str) -> Result<(), String> {
        if u.len() < 3
            || u.len() > 32
            || !u
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err("invalid username (3-32 chars, alphanumeric/_/-)".into());
        }
        Ok(())
    }

    pub fn setup_initial_admin(&mut self, username: &str, password: &str) -> Result<(), String> {
        if !self.needs_setup() {
            return Err("initial administrator already configured".into());
        }
        Self::validate_username(username)?;
        let salt = csprng_hex(16)?;
        let hash = hash_password_argon2id(password, &salt)?;
        self.users.insert(
            username.to_string(),
            UserRecord {
                username: username.to_string(),
                role: Role::Administrator,
                password_hash: hash,
                salt_hex: salt,
                created_at: now_epoch(),
                disabled: false,
                mfa_enabled: false,
                mfa_secret: String::new(),
                mfa_last_step: 0,
                mfa_recovery_hashes: Vec::new(),
            },
        );
        self.persist_users()
    }

    pub fn create_user(
        &mut self,
        username: &str,
        password: &str,
        role: Role,
    ) -> Result<(), String> {
        Self::validate_username(username)?;
        if self.users.contains_key(username) {
            return Err("user already exists".into());
        }
        let salt = csprng_hex(16)?;
        let hash = hash_password_argon2id(password, &salt)?;
        self.users.insert(
            username.to_string(),
            UserRecord {
                username: username.to_string(),
                role,
                password_hash: hash,
                salt_hex: salt,
                created_at: now_epoch(),
                disabled: false,
                mfa_enabled: false,
                mfa_secret: String::new(),
                mfa_last_step: 0,
                mfa_recovery_hashes: Vec::new(),
            },
        );
        self.persist_users()
    }

    pub fn reset_or_create_user(
        &mut self,
        username: &str,
        password: &str,
        role: Role,
    ) -> Result<(), String> {
        Self::validate_username(username)?;
        let salt = csprng_hex(16)?;
        let hash = hash_password_argon2id(password, &salt)?;
        self.users.insert(
            username.to_string(),
            UserRecord {
                username: username.to_string(),
                role,
                password_hash: hash,
                salt_hex: salt,
                created_at: now_epoch(),
                disabled: false,
                mfa_enabled: false,
                mfa_secret: String::new(),
                mfa_last_step: 0,
                mfa_recovery_hashes: Vec::new(),
            },
        );
        self.sessions.retain(|_, s| s.username != username);
        self.persist_users()
    }

    pub fn set_user_disabled(&mut self, username: &str, disabled: bool) -> Result<(), String> {
        let Some(u) = self.users.get_mut(username) else {
            return Err("user not found".into());
        };
        u.disabled = disabled;
        if disabled {
            self.sessions.retain(|_, s| s.username != username);
        }
        self.persist_users()
    }

    pub fn list_users(&self) -> Vec<Value> {
        self.users
            .values()
            .map(|u| {
                obj(vec![
                    ("username", Value::String(u.username.clone())),
                    ("role", Value::String(u.role.as_str().into())),
                    ("created_at", Value::Number(u.created_at as f64)),
                    ("disabled", Value::Bool(u.disabled)),
                ])
            })
            .collect()
    }

    pub fn check_rate_limit(&mut self, client_ip: &str) -> bool {
        let now = now_epoch();
        let entry = self.rate_limits.entry(client_ip.to_string()).or_default();
        entry.retain(|&ts| now.saturating_sub(ts) < RATE_WINDOW_SECS);
        if entry.len() >= RATE_MAX_ATTEMPTS {
            return false;
        }
        entry.push(now);
        true
    }

    pub fn login(
        &mut self,
        username: &str,
        password: &str,
        client_ip: &str,
    ) -> Result<Session, String> {
        if !self.check_rate_limit(client_ip) {
            return Err("rate_limited".into());
        }
        let Some(user) = self.users.get(username).cloned() else {
            return Err("invalid_credentials".into());
        };
        if user.disabled {
            return Err("account_disabled".into());
        }
        let ok = verify_password_argon2id(password, &user.salt_hex, &user.password_hash)?;
        if !ok {
            return Err("invalid_credentials".into());
        }
        let now = now_epoch();
        if user.mfa_enabled {
            self.pending_mfa.retain(|_, p| p.expires_at > now);
            let ch = csprng_hex(24)?;
            self.pending_mfa.insert(
                ch.clone(),
                PendingMfa {
                    username: user.username,
                    expires_at: now + 300,
                    client_ip: client_ip.to_string(),
                },
            );
            return Err(format!("mfa_required:{ch}"));
        }
        self.issue_session_for_user(user.username, user.role, client_ip, now)
    }

    fn issue_session_for_user(
        &mut self,
        username: String,
        role: Role,
        client_ip: &str,
        now: u64,
    ) -> Result<Session, String> {
        self.purge_expired(now);
        // Enforce max concurrent sessions per user by evicting oldest.
        let mut user_tokens: Vec<(u64, String)> = self
            .sessions
            .values()
            .filter(|s| s.username == username)
            .map(|s| (s.created_at, s.token.clone()))
            .collect();
        user_tokens.sort_by_key(|(ts, _)| *ts);
        while user_tokens.len() >= self.session_policy.max_concurrent_sessions {
            let (_, oldest) = user_tokens.remove(0);
            self.sessions.remove(&oldest);
        }
        let token = csprng_hex(32)?;
        let session_id = csprng_hex(8)?;
        let csrf = csprng_hex(16)?;
        let abs_exp = now + self.session_policy.absolute_lifetime_secs;
        let idle_exp = (now + self.session_policy.idle_timeout_secs).min(abs_exp);
        let session = Session {
            token: token.clone(),
            session_id,
            csrf,
            username,
            role,
            created_at: now,
            last_activity_at: now,
            idle_expires_at: idle_exp,
            expires_at: abs_exp,
            client_ip: client_ip.to_string(),
        };
        self.sessions.insert(token, session.clone());
        Ok(session)
    }

    pub fn user_mfa_enabled(&self, username: &str) -> bool {
        self.users.get(username).map(|u| u.mfa_enabled).unwrap_or(false)
    }

    pub fn confirm_mfa(&mut self, username: &str, secret: &str, code: &str) -> Result<Vec<String>, String> {
        let now = now_epoch();
        let Some(step) = verify_totp_step(secret, code, now) else {
            return Err("invalid TOTP code".into());
        };
        let mut plain_codes = Vec::with_capacity(8);
        let mut hashes = Vec::with_capacity(8);
        for _ in 0..8 {
            let raw = csprng_hex(4)?.to_ascii_uppercase();
            let formatted = format!("{}-{}", &raw[..4], &raw[4..]);
            hashes.push(sha256_hex(formatted.as_bytes()));
            plain_codes.push(formatted);
        }
        let u = self.users.get_mut(username).ok_or_else(|| "unknown user".to_string())?;
        u.mfa_enabled = true;
        u.mfa_secret = secret.to_string();
        u.mfa_last_step = step;
        u.mfa_recovery_hashes = hashes;
        self.persist_users()?;
        Ok(plain_codes)
    }

    pub fn regenerate_recovery_codes(&mut self, username: &str, password: &str) -> Result<Vec<String>, String> {
        let u = self.users.get(username).ok_or_else(|| "unknown user".to_string())?;
        if !u.mfa_enabled {
            return Err("mfa_not_enabled".into());
        }
        if !verify_password_argon2id(password, &u.salt_hex, &u.password_hash)? {
            return Err("invalid_credentials".into());
        }
        let mut plain_codes = Vec::with_capacity(8);
        let mut hashes = Vec::with_capacity(8);
        for _ in 0..8 {
            let raw = csprng_hex(4)?.to_ascii_uppercase();
            let formatted = format!("{}-{}", &raw[..4], &raw[4..]);
            hashes.push(sha256_hex(formatted.as_bytes()));
            plain_codes.push(formatted);
        }
        let u_mut = self.users.get_mut(username).ok_or_else(|| "unknown user".to_string())?;
        u_mut.mfa_recovery_hashes = hashes;
        self.persist_users()?;
        Ok(plain_codes)
    }

    pub fn disable_mfa(&mut self, username: &str) -> Result<(), String> {
        let u = self.users.get_mut(username).ok_or_else(|| "unknown user".to_string())?;
        u.mfa_enabled = false;
        u.mfa_secret.clear();
        u.mfa_last_step = 0;
        u.mfa_recovery_hashes.clear();
        self.persist_users()
    }

    pub fn complete_mfa_login(
        &mut self,
        challenge_token: &str,
        code: &str,
        client_ip: &str,
    ) -> Result<Session, String> {
        if !self.check_rate_limit(client_ip) {
            return Err("rate_limited".into());
        }
        let now = now_epoch();
        self.pending_mfa.retain(|_, p| p.expires_at > now);
        let Some(pending) = self.pending_mfa.get(challenge_token).cloned() else {
            return Err("invalid_or_expired_challenge".into());
        };
        if pending.client_ip != client_ip {
            return Err("challenge_ip_mismatch".into());
        }
        let clean = code.trim();
        let (username, role) = {
            let Some(u) = self.users.get_mut(&pending.username) else {
                return Err("unknown_user".into());
            };
            if u.disabled {
                return Err("account_disabled".into());
            }
            if let Some(step) = verify_totp_step(&u.mfa_secret, clean, now) {
                if step <= u.mfa_last_step {
                    return Err("totp_replay_rejected".into());
                }
                u.mfa_last_step = step;
            } else {
                let norm = clean.to_ascii_uppercase();
                let h = sha256_hex(norm.as_bytes());
                if let Some(pos) = u.mfa_recovery_hashes.iter().position(|x| constant_time_eq(x.as_bytes(), h.as_bytes())) {
                    u.mfa_recovery_hashes.remove(pos);
                } else {
                    return Err("invalid_mfa_code".into());
                }
            }
            (u.username.clone(), u.role)
        };
        self.pending_mfa.remove(challenge_token);
        self.persist_users()?;
        self.issue_session_for_user(username, role, client_ip, now)
    }

    fn purge_expired(&mut self, now: u64) {
        self.sessions.retain(|_, s| {
            let active_user = self
                .users
                .get(&s.username)
                .map(|u| !u.disabled)
                .unwrap_or(false);
            active_user && s.effective_expiry() > now
        });
    }

    pub fn validate_session(&mut self, token: &str) -> Option<Session> {
        self.validate_session_ex(token, true)
    }

    /// Validates a session against both idle and absolute timeouts and user status.
    /// Background polling MUST pass `touch_activity = false` so polling never keeps
    /// an idle session alive indefinitely.
    pub fn validate_session_ex(&mut self, token: &str, touch_activity: bool) -> Option<Session> {
        let now = now_epoch();
        self.purge_expired(now);
        let idle_secs = self.session_policy.idle_timeout_secs;
        let sess = self.sessions.get_mut(token)?;
        if touch_activity {
            sess.last_activity_at = now;
            sess.idle_expires_at = (now + idle_secs).min(sess.expires_at);
        }
        Some(sess.clone())
    }

    pub fn renew_session(&mut self, token: &str) -> Result<Session, String> {
        let now = now_epoch();
        self.purge_expired(now);
        let idle_secs = self.session_policy.idle_timeout_secs;
        let Some(sess) = self.sessions.get_mut(token) else {
            return Err("session_expired".into());
        };
        if sess.expires_at <= now {
            self.sessions.remove(token);
            return Err("session_expired".into());
        }
        sess.last_activity_at = now;
        sess.idle_expires_at = (now + idle_secs).min(sess.expires_at);
        Ok(sess.clone())
    }

    pub fn revoke_session(&mut self, token: &str) -> bool {
        self.sessions.remove(token).is_some()
    }

    pub fn revoke_session_by_id(&mut self, session_id: &str) -> bool {
        let key = self
            .sessions
            .values()
            .find(|s| s.session_id == session_id)
            .map(|s| s.token.clone());
        match key {
            Some(k) => self.sessions.remove(&k).is_some(),
            None => false,
        }
    }

    pub fn revoke_other_sessions(&mut self, keep_token: &str) -> usize {
        let before = self.sessions.len();
        self.sessions.retain(|t, _| t == keep_token);
        before.saturating_sub(self.sessions.len())
    }

    /// Returns active session inventory WITHOUT exposing raw session tokens or CSRF tokens.
    pub fn list_active_sessions(&mut self, current_token: Option<&str>) -> Vec<Value> {
        let now = now_epoch();
        self.purge_expired(now);
        let mut out: Vec<Value> = self
            .sessions
            .values()
            .map(|s| {
                obj(vec![
                    ("session_id", Value::String(s.session_id.clone())),
                    ("username", Value::String(s.username.clone())),
                    ("role", Value::String(s.role.as_str().into())),
                    ("client_ip", Value::String(s.client_ip.clone())),
                    ("created_at", Value::Number(s.created_at as f64)),
                    ("last_activity_at", Value::Number(s.last_activity_at as f64)),
                    ("idle_expires_at", Value::Number(s.idle_expires_at as f64)),
                    ("expires_at", Value::Number(s.expires_at as f64)),
                    ("current", Value::Bool(current_token == Some(s.token.as_str()))),
                ])
            })
            .collect();
        out.sort_by(|a, b| {
            let ca = a.get_u64("last_activity_at").unwrap_or(0);
            let cb = b.get_u64("last_activity_at").unwrap_or(0);
            cb.cmp(&ca)
        });
        out
    }

    #[cfg(test)]
    fn insert_test_session(&mut self, username: &str, role: Role, created_at: u64, last_activity_at: u64) -> String {
        let token = format!("tok-{username}-{created_at}-{}", self.sessions.len());
        let abs = created_at + self.session_policy.absolute_lifetime_secs;
        let idle = (last_activity_at + self.session_policy.idle_timeout_secs).min(abs);
        self.sessions.insert(
            token.clone(),
            Session {
                token: token.clone(),
                session_id: format!("sid{}", self.sessions.len()),
                csrf: "csrf-test".into(),
                username: username.into(),
                role,
                created_at,
                last_activity_at,
                idle_expires_at: idle,
                expires_at: abs,
                client_ip: "127.0.0.1".into(),
            },
        );
        token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_mgr(tag: &str) -> (AuthManager, PathBuf) {
        let dir = std::env::temp_dir().join(format!("aegis-auth-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut mgr = AuthManager::load(&dir);
        mgr.users.insert(
            "admin".into(),
            UserRecord {
                username: "admin".into(),
                role: Role::Administrator,
                password_hash: "$argon2id$test".into(),
                salt_hex: "0011223344556677".into(),
                created_at: now_epoch(),
                disabled: false,
                mfa_enabled: false,
                mfa_secret: String::new(),
                mfa_last_step: 0,
                mfa_recovery_hashes: Vec::new(),
            },
        );
        (mgr, dir)
    }

    #[test]
    fn rbac_enforces_least_privilege() {
        assert!(Role::Administrator.can_manage_users());
        assert!(Role::NetworkOperator.can_write_firewall());
        assert!(!Role::NetworkOperator.can_manage_users());
        assert!(!Role::SecurityAuditor.can_write_firewall());
        assert!(Role::SecurityAuditor.can_read_audit());
        assert!(!Role::ReadOnly.can_manage_dns());
    }

    #[test]
    fn rate_limiter_blocks_burst() {
        let (mut mgr, dir) = mk_mgr("rl");
        for _ in 0..RATE_MAX_ATTEMPTS {
            assert!(mgr.check_rate_limit("192.0.2.10"));
        }
        assert!(!mgr.check_rate_limit("192.0.2.10"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[test]
    fn idle_and_absolute_expiration_enforced() {
        let (mut mgr, dir) = mk_mgr("exp");
        mgr.set_session_policy(SessionPolicy {
            idle_timeout_secs: 60,
            absolute_lifetime_secs: 300,
            warning_secs: 15,
            max_concurrent_sessions: 3,
        })
        .unwrap();
        let now = now_epoch();
        // Idle-expired session must fail even on touch
        let tok_idle = mgr.insert_test_session("admin", Role::Administrator, now - 120, now - 61);
        assert!(mgr.validate_session_ex(&tok_idle, false).is_none());
        // Absolute-expired session must fail even if recently active
        let tok_abs = mgr.insert_test_session("admin", Role::Administrator, now - 301, now - 1);
        assert!(mgr.validate_session_ex(&tok_abs, true).is_none());
        // Polling (touch=false) must NOT move last_activity_at
        let tok_ok = mgr.insert_test_session("admin", Role::Administrator, now - 10, now - 10);
        let s1 = mgr.validate_session_ex(&tok_ok, false).unwrap();
        assert_eq!(s1.last_activity_at, now - 10);
        let s2 = mgr.validate_session_ex(&tok_ok, true).unwrap();
        assert!(s2.last_activity_at >= now);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_user_revokes_active_sessions() {
        let (mut mgr, dir) = mk_mgr("dis");
        let now = now_epoch();
        let tok = mgr.insert_test_session("admin", Role::Administrator, now, now);
        assert!(mgr.validate_session_ex(&tok, false).is_some());
        mgr.set_user_disabled("admin", true).unwrap();
        assert!(mgr.validate_session_ex(&tok, false).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_inventory_omits_secrets_and_revokes_by_id() {
        let (mut mgr, dir) = mk_mgr("inv");
        let now = now_epoch();
        let tok = mgr.insert_test_session("admin", Role::Administrator, now, now);
        let inv = mgr.list_active_sessions(Some(&tok));
        assert_eq!(inv.len(), 1);
        assert!(inv[0].get("token").is_none());
        assert!(inv[0].get("csrf").is_none());
        let sid = inv[0].get_str("session_id").unwrap().to_string();
        assert!(mgr.revoke_session_by_id(&sid));
        assert!(mgr.validate_session_ex(&tok, false).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn totp_rfc6238_generates_and_verifies_codes() {
        // RFC 6238 SHA1 test secret: "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(totp_code(b32, 59).unwrap(), "287082");
        assert!(verify_totp(b32, "287082", 59));
        assert!(verify_totp(b32, "287082", 89)); // +1 step window
        assert!(!verify_totp(b32, "000000", 59));
        let sec = generate_totp_secret().unwrap();
        assert_eq!(sec.len(), 32);
        let code = totp_code(&sec, 1_700_000_000).unwrap();
        assert!(verify_totp(&sec, &code, 1_700_000_000));
    }

    #[test]
    fn mfa_login_enforces_challenge_replay_and_recovery() {
        let (mut mgr, dir) = mk_mgr("mfa-flow");
        mgr.reset_or_create_user("alice", "StrongPass!99", Role::Administrator).unwrap();
        let sec = generate_totp_secret().unwrap();
        let code = totp_code(&sec, now_epoch()).unwrap();
        let recovery = mgr.confirm_mfa("alice", &sec, &code).unwrap();
        assert_eq!(recovery.len(), 8);
        assert!(mgr.user_mfa_enabled("alice"));

        // Password login must require MFA challenge
        let err = mgr.login("alice", "StrongPass!99", "10.0.0.5").unwrap_err();
        let ch = err.strip_prefix("mfa_required:").expect("mfa_required prefix");

        // Replay of same TOTP code used at confirm must be rejected
        assert_eq!(mgr.complete_mfa_login(ch, &code, "10.0.0.5").unwrap_err(), "totp_replay_rejected");

        // Concurrent challenge isolation: wrong client IP must be rejected
        assert_eq!(mgr.complete_mfa_login(ch, &recovery[0], "10.0.0.99").unwrap_err(), "challenge_ip_mismatch");

        // Recovery code succeeds once and is then invalidated
        let sess = mgr.complete_mfa_login(ch, &recovery[0], "10.0.0.5").unwrap();
        assert_eq!(sess.username, "alice");
        // Challenge replay must be rejected
        assert_eq!(mgr.complete_mfa_login(ch, &recovery[1], "10.0.0.5").unwrap_err(), "invalid_or_expired_challenge");

        let err2 = mgr.login("alice", "StrongPass!99", "10.0.0.5").unwrap_err();
        let ch2 = err2.strip_prefix("mfa_required:").unwrap();
        assert_eq!(mgr.complete_mfa_login(ch2, &recovery[0], "10.0.0.5").unwrap_err(), "invalid_mfa_code");

        // Recovery code regeneration requires valid password and replaces old codes
        assert!(mgr.regenerate_recovery_codes("alice", "WrongPass").is_err());
        let regen = mgr.regenerate_recovery_codes("alice", "StrongPass!99").unwrap();
        assert_eq!(regen.len(), 8);
        assert_eq!(mgr.complete_mfa_login(ch2, &recovery[1], "10.0.0.5").unwrap_err(), "invalid_mfa_code");
        let sess2 = mgr.complete_mfa_login(ch2, &regen[0], "10.0.0.5").unwrap();
        assert_eq!(sess2.username, "alice");
        let _ = fs::remove_dir_all(&dir);
    }
}

fn sha256_hex(msg: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut data = msg.to_vec();
    let bit_len = (msg.len() as u64) * 8;
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in data.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

fn sha1_digest(msg: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (msg.len() as u64) * 8;
    let mut m = msg.to_vec();
    m.push(0x80);
    while (m.len() % 64) != 56 {
        m.push(0);
    }
    m.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in m.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4*i], chunk[4*i+1], chunk[4*i+2], chunk[4*i+3]]);
        }
        for i in 16..80 {
            w[i] = (w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d; d = c; c = b.rotate_left(30); b = a; a = temp;
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d); h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, &val) in h.iter().enumerate() {
        out[4*i..4*i+4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let d = sha1_digest(key);
        k_pad[..20].copy_from_slice(&d);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut i_key = Vec::with_capacity(64 + msg.len());
    let mut o_key = Vec::with_capacity(64 + 20);
    for &b in &k_pad { i_key.push(b ^ 0x36); o_key.push(b ^ 0x5c); }
    i_key.extend_from_slice(msg);
    let inner = sha1_digest(&i_key);
    o_key.extend_from_slice(&inner);
    sha1_digest(&o_key)
}

fn base32_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut bits = 0u32;
    let mut val = 0u32;
    let mut out = Vec::new();
    for ch in s.trim().to_ascii_uppercase().bytes() {
        if ch == b'=' { break; }
        let v = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => return Err("invalid base32 char".into()),
        };
        val = (val << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((val >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn generate_totp_secret() -> Result<String, String> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let hex = csprng_hex(16)?;
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).filter_map(|i| u8::from_str_radix(&hex[i..i+2], 16).ok()).collect();
    let mut out = String::with_capacity(32);
    for i in 0..32 {
        out.push(ALPHA[(bytes[i % bytes.len()] as usize) % 32] as char);
    }
    Ok(out)
}

pub fn totp_code(secret_b32: &str, epoch: u64) -> Result<String, String> {
    let key = base32_decode(secret_b32)?;
    let counter = (epoch / 30).to_be_bytes();
    let mac = hmac_sha1(&key, &counter);
    let off = (mac[19] & 0x0f) as usize;
    let bin = (((mac[off] & 0x7f) as u32) << 24)
        | ((mac[off + 1] as u32) << 16)
        | ((mac[off + 2] as u32) << 8)
        | (mac[off + 3] as u32);
    Ok(format!("{:06}", bin % 1_000_000))
}

pub fn verify_totp_step(secret_b32: &str, code: &str, epoch: u64) -> Option<u64> {
    let clean = code.trim();
    if clean.len() != 6 || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    for delta in [-30i64, 0, 30] {
        let t = (epoch as i64 + delta).max(0) as u64;
        if let Ok(expected) = totp_code(secret_b32, t) {
            if constant_time_eq(clean.as_bytes(), expected.as_bytes()) {
                return Some(t / 30);
            }
        }
    }
    None
}

pub fn verify_totp(secret_b32: &str, code: &str, epoch: u64) -> bool {
    verify_totp_step(secret_b32, code, epoch).is_some()
}
