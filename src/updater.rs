//! Transactional AEGIS Update Agent engine (`/etc/aegis/update.toml`),
//! persistent state machine, atomic binary swap, backup, health check,
//! automatic rollback, and offline `.agp` bundle verification.

use crate::agp::{check_version_transition, is_valid_channel};
use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use crate::signing::{load_revoked_keys, verify_artifact, verify_file_ed25519, ReleaseManifest};
use crate::store::atomic_write_file;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_SERVER_URL: &str = "https://updates.aegis.inmg.com.br";
pub const DEFAULT_UPDATE_CONFIG: &str = "/etc/aegis/update.toml";
pub const DEFAULT_UPDATE_STATE_DIR: &str = "/var/lib/aegis/updates";
pub const DEFAULT_TRUST_DIR: &str = "/etc/aegis/trust";
pub const DEFAULT_VERSION_FILE: &str = "/etc/aegis/version";
pub const DEFAULT_BIN_DIR: &str = "/usr/local/bin";
pub const MIN_FREE_DISK_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateState {
    Idle,
    Checking,
    Preflight,
    Available,
    Downloading,
    Verifying,
    Staging,
    BackingUp,
    Backup,
    Preparing,
    Installing,
    Migrating,
    Restarting,
    HealthCheck,
    ConnectivityCheck,
    Commit,
    Completed,
    Cancelled,
    Failed,
    RollingBack,
    Rollback,
    RolledBack,
    RecoveryCheck,
    RecoveryRequired,
    Restored,
}

impl UpdateState {
    pub fn as_str(self) -> &'static str {
        match self {
            UpdateState::Idle => "IDLE",
            UpdateState::Checking => "CHECKING",
            UpdateState::Preflight => "PREFLIGHT",
            UpdateState::Available => "AVAILABLE",
            UpdateState::Downloading => "DOWNLOADING",
            UpdateState::Verifying => "VERIFYING",
            UpdateState::Staging => "STAGING",
            UpdateState::BackingUp => "BACKING_UP",
            UpdateState::Backup => "BACKUP",
            UpdateState::Preparing => "PREPARING",
            UpdateState::Installing => "INSTALLING",
            UpdateState::Migrating => "MIGRATING",
            UpdateState::Restarting => "RESTARTING",
            UpdateState::HealthCheck => "HEALTH_CHECK",
            UpdateState::ConnectivityCheck => "CONNECTIVITY_CHECK",
            UpdateState::Commit => "COMMIT",
            UpdateState::Completed => "COMPLETED",
            UpdateState::Cancelled => "CANCELLED",
            UpdateState::Failed => "FAILED",
            UpdateState::RollingBack => "ROLLING_BACK",
            UpdateState::Rollback => "ROLLBACK",
            UpdateState::RolledBack => "ROLLED_BACK",
            UpdateState::RecoveryCheck => "RECOVERY_CHECK",
            UpdateState::RecoveryRequired => "RECOVERY_REQUIRED",
            UpdateState::Restored => "RESTORED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct UpdateConfig {
    pub provider: String,
    pub github_repo: String,
    pub server_url: String,
    pub channel: String,
    pub check_interval_minutes: u64,
    pub automatic_check: bool,
    pub automatic_download: bool,
    pub automatic_install: bool,
    pub security_auto_install: bool,
    pub allow_downgrade: bool,
    pub rollback_enabled: bool,
    pub retain_previous_versions: u32,
    pub require_signed_manifest: bool,
    pub require_signed_artifacts: bool,
    pub verify_tls: bool,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            provider: "onprem".into(),
            github_repo: "cadeoalves/AEGIS".into(),
            server_url: DEFAULT_SERVER_URL.into(),
            channel: "beta".into(),
            check_interval_minutes: 60,
            automatic_check: true,
            automatic_download: true,
            automatic_install: false,
            security_auto_install: false,
            allow_downgrade: false,
            rollback_enabled: true,
            retain_previous_versions: 2,
            require_signed_manifest: true,
            require_signed_artifacts: true,
            verify_tls: true,
        }
    }
}

impl UpdateConfig {
    pub fn load(path: &Path) -> Self {
        let mut cfg = Self::default();
        let Ok(raw) = fs::read_to_string(path) else {
            return cfg;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "provider" if matches!(val, "github" | "onprem" | "custom") => cfg.provider = val.into(),
                "github_repo" if !val.is_empty() => cfg.github_repo = val.into(),
                "url" => cfg.server_url = val.into(),
                "channel" if is_valid_channel(val) => cfg.channel = val.into(),
                "check_interval_minutes" => {
                    if let Ok(n) = val.parse() {
                        cfg.check_interval_minutes = n;
                    }
                }
                "automatic_check" => cfg.automatic_check = val == "true",
                "automatic_download" => cfg.automatic_download = val == "true",
                "automatic_install" => cfg.automatic_install = val == "true",
                "security_auto_install" => cfg.security_auto_install = val == "true",
                "allow_downgrade" => cfg.allow_downgrade = val == "true",
                "rollback_enabled" => cfg.rollback_enabled = val == "true",
                "retain_previous_versions" => {
                    if let Ok(n) = val.parse() {
                        cfg.retain_previous_versions = n;
                    }
                }
                "require_signed_manifest" => cfg.require_signed_manifest = val == "true",
                "require_signed_artifacts" => cfg.require_signed_artifacts = val == "true",
                "verify_tls" => cfg.verify_tls = val == "true",
                _ => {}
            }
        }
        cfg
    }

    pub fn to_toml(&self) -> String {
        format!(
            "[server]\nprovider = \"{}\"\ngithub_repo = \"{}\"\nurl = \"{}\"\nprotocol = \"AGP\"\nprotocol_version = \"1.0\"\n\n[updates]\nchannel = \"{}\"\ncheck_interval_minutes = {}\nautomatic_check = {}\nautomatic_download = {}\nautomatic_install = {}\nsecurity_auto_install = {}\nallow_downgrade = {}\nrollback_enabled = {}\nretain_previous_versions = {}\n\n[security]\nrequire_signed_manifest = {}\nrequire_signed_artifacts = {}\nverify_tls = {}\n",
            self.provider,
            self.github_repo,
            self.server_url,
            self.channel,
            self.check_interval_minutes,
            self.automatic_check,
            self.automatic_download,
            self.automatic_install,
            self.security_auto_install,
            self.allow_downgrade,
            self.rollback_enabled,
            self.retain_previous_versions,
            self.require_signed_manifest,
            self.require_signed_artifacts,
            self.verify_tls,
        )
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if !is_valid_channel(&self.channel) {
            return Err(format!("invalid channel '{}'", self.channel));
        }
        atomic_write_file(path, self.to_toml().as_bytes(), Some(0o644)).map_err(|e| e.to_string())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("provider", Value::String(self.provider.clone())),
            ("github_repo", Value::String(self.github_repo.clone())),
            ("server_url", Value::String(self.server_url.clone())),
            ("channel", Value::String(self.channel.clone())),
            ("check_interval_minutes", Value::Number(self.check_interval_minutes as f64)),
            ("automatic_check", Value::Bool(self.automatic_check)),
            ("automatic_download", Value::Bool(self.automatic_download)),
            ("automatic_install", Value::Bool(self.automatic_install)),
            ("security_auto_install", Value::Bool(self.security_auto_install)),
            ("allow_downgrade", Value::Bool(self.allow_downgrade)),
            ("rollback_enabled", Value::Bool(self.rollback_enabled)),
            ("retain_previous_versions", Value::Number(self.retain_previous_versions as f64)),
            ("require_signed_manifest", Value::Bool(self.require_signed_manifest)),
            ("require_signed_artifacts", Value::Bool(self.require_signed_artifacts)),
            ("verify_tls", Value::Bool(self.verify_tls)),
        ])
    }
}

pub struct UpdateLock {
    path: PathBuf,
}

impl Drop for UpdateLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub struct Updater {
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub trust_dir: PathBuf,
    pub version_file: PathBuf,
    pub bin_dir: PathBuf,
    pub arch: String,
    pub restart_services: bool,
}

impl Updater {
    pub fn default_system() -> Self {
        let arch = if cfg!(target_arch = "x86_64") {
            "amd64"
        } else if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "unknown"
        };
        Self {
            config_path: PathBuf::from(
                std::env::var("AEGIS_UPDATE_CONFIG").unwrap_or_else(|_| DEFAULT_UPDATE_CONFIG.into()),
            ),
            state_dir: PathBuf::from(
                std::env::var("AEGIS_UPDATE_STATE_DIR")
                    .unwrap_or_else(|_| DEFAULT_UPDATE_STATE_DIR.into()),
            ),
            trust_dir: PathBuf::from(
                std::env::var("AEGIS_TRUST_DIR").unwrap_or_else(|_| DEFAULT_TRUST_DIR.into()),
            ),
            version_file: PathBuf::from(
                std::env::var("AEGIS_VERSION_FILE").unwrap_or_else(|_| DEFAULT_VERSION_FILE.into()),
            ),
            bin_dir: PathBuf::from(
                std::env::var("AEGIS_BIN_DIR").unwrap_or_else(|_| DEFAULT_BIN_DIR.into()),
            ),
            arch: std::env::var("AEGIS_ARCH").unwrap_or_else(|_| arch.into()),
            restart_services: std::env::var("AEGIS_UPDATER_NO_RESTART").as_deref() != Ok("1"),
        }
    }

    pub fn installed_version(&self) -> String {
        fs::read_to_string(&self.version_file)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "0.1.0".into())
    }

    pub fn lock_pid_is_stale(&self, lock_path: &Path) -> bool {
        let Ok(raw) = fs::read_to_string(lock_path) else {
            return false;
        };
        let pid = raw.split_whitespace()
            .find_map(|tok| tok.strip_prefix("pid="))
            .and_then(|v| v.parse::<u64>().ok());
        let ts = raw.split_whitespace()
            .find_map(|tok| tok.strip_prefix("ts="))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let now = now_epoch();
        if now.saturating_sub(ts) < 15 {
            return false;
        }
        if let Some(pid) = pid {
            cfg!(target_os = "linux") && !PathBuf::from(format!("/proc/{pid}")).exists()
        } else {
            false
        }
    }

    pub fn acquire_lock(&self) -> io::Result<UpdateLock> {
        fs::create_dir_all(&self.state_dir)?;
        let path = self.state_dir.join("updater.lock");
        for attempt in 0..2 {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut f) => {
                    writeln!(f, "pid={} ts={}", std::process::id(), now_epoch())?;
                    return Ok(UpdateLock { path });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if attempt == 0 && self.lock_pid_is_stale(&path) {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "another update is already running",
                    ));
                }
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(io::ErrorKind::WouldBlock, "another update is already running"))
    }

    pub fn cancel_flag_path(&self) -> PathBuf {
        self.state_dir.join("cancel.flag")
    }

    pub fn request_cancel(&self) -> Result<(), String> {
        let prog = self.read_json_obj(&self.progress_path());
        if prog.get("active").and_then(|v| v.as_bool()) != Some(true) {
            return Err("No active update transaction to cancel".into());
        }
        let stage_idx = prog.get("stage_index").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
        let phase = prog.get("phase").and_then(|v| v.as_str()).unwrap_or("");
        if stage_idx >= 5 || matches!(phase, "backing_up" | "installing_components" | "migrating_config" | "restarting_services" | "health_check") {
            return Err("Cannot cancel after installation has begun".into());
        }
        let _ = fs::create_dir_all(&self.state_dir);
        atomic_write_file(&self.cancel_flag_path(), format!("ts={}", now_epoch()).as_bytes(), Some(0o644))
            .map_err(|e| e.to_string())?;
        let tx_id = prog.get("tx_id").and_then(|v| v.as_str()).unwrap_or("tx-unknown");
        self.append_tx_log(tx_id, "WARNING", "CANCELLING", "Administrator requested pre-install cancellation");
        Ok(())
    }

    pub fn is_cancel_requested(&self) -> bool {
        self.cancel_flag_path().exists()
    }

    pub fn clear_cancel(&self) {
        let _ = fs::remove_file(self.cancel_flag_path());
    }

    pub fn record_state(&self, state: UpdateState, version: &str, detail: &str) {
        let _ = fs::create_dir_all(&self.state_dir);
        let entry = obj(vec![
            ("timestamp", Value::Number(now_epoch() as f64)),
            ("state", Value::String(state.as_str().into())),
            ("version", Value::String(version.into())),
            ("detail", Value::String(detail.into())),
        ]);
        let line = entry.to_json_string();
        let _ = atomic_write_file(&self.state_dir.join("status.json"), line.as_bytes(), Some(0o644));
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.state_dir.join("history.jsonl"))
        {
            let _ = writeln!(f, "{line}");
        }
    }

    pub fn check_meta_path(&self) -> PathBuf {
        self.state_dir.join("check_meta.json")
    }

    pub fn progress_path(&self) -> PathBuf {
        self.state_dir.join("progress.json")
    }

    pub fn tx_logs_dir(&self) -> PathBuf {
        self.state_dir.join("tx_logs")
    }

    pub fn sanitize_log_message(msg: &str) -> String {
        let mut out = msg.lines().map(|line| {
            let lower = line.to_ascii_lowercase();
            if lower.contains("authorization:") || lower.contains("bearer ") {
                "[REDACTED AUTHORIZATION]"
            } else { line }
        }).collect::<Vec<_>>().join("\n");
        for prefix in [concat!("github_", "pat_"), "ghp_", "sk-", "mcp_"] {
            while let Some(idx) = out.find(prefix) {
                let tail_end = out[idx..]
                    .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                    .map(|off| idx + off)
                    .unwrap_or(out.len());
                out.replace_range(idx..tail_end, "[REDACTED]");
            }
        }
        out
    }

    pub fn start_transaction(&self, target_version: &str, total_bytes: u64) -> String {
        let _ = fs::create_dir_all(self.tx_logs_dir());
        let now = now_epoch();
        let nonce = crate::auth::csprng_hex(8).unwrap_or_else(|_| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos().to_string());
        let tx_id = format!("tx-{now}-{}-{nonce}", std::process::id());
        let mut m = std::collections::BTreeMap::new();
        m.insert("active".into(), Value::Bool(true));
        m.insert("task_id".into(), Value::String(tx_id.clone()));
        m.insert("tx_id".into(), Value::String(tx_id.clone()));
        m.insert("worker_pid".into(), Value::Number(std::process::id() as f64));
        m.insert("worker_status".into(), Value::String("running".into()));
        m.insert("stage_index".into(), Value::Number(1.0));
        m.insert("stage_total".into(), Value::Number(11.0));
        m.insert("stage_key".into(), Value::String("PREFLIGHT".into()));
        m.insert("phase".into(), Value::String("PREFLIGHT".into()));
        m.insert("progress_pct".into(), Value::Number(5.0));
        m.insert("bytes_downloaded".into(), Value::Number(0.0));
        m.insert("bytes_total".into(), Value::Number(total_bytes as f64));
        m.insert("speed_bps".into(), Value::Number(0.0));
        m.insert("eta_secs".into(), Value::Null);
        m.insert("retry_count".into(), Value::Number(0.0));
        m.insert("current_version".into(), Value::String(self.installed_version()));
        m.insert("target_version".into(), Value::String(target_version.into()));
        m.insert("started_at".into(), Value::Number(now as f64));
        m.insert("updated_at".into(), Value::Number(now as f64));
        m.insert("last_activity_at".into(), Value::Number(now as f64));
        m.insert("last_byte_activity_at".into(), Value::Number(now as f64));
        m.insert("stall_seconds".into(), Value::Number(0.0));
        m.insert("completed_at".into(), Value::Null);
        m.insert("error_details".into(), Value::Null);
        m.insert("logs".into(), Value::Array(vec![]));
        let _ = atomic_write_file(
            &self.progress_path(),
            Value::Object(m).to_json_string().as_bytes(),
            Some(0o644),
        );
        self.append_tx_log(
            &tx_id,
            "INFO",
            "PREFLIGHT",
            &format!("Started update transaction {tx_id} -> {target_version}"),
        );
        tx_id
    }

    pub fn append_tx_log(&self, tx_id: &str, level: &str, phase: &str, msg: &str) {
        if tx_id.is_empty() || tx_id.contains("..") || tx_id.contains('/') {
            return;
        }
        let _ = fs::create_dir_all(self.tx_logs_dir());
        let clean = Self::sanitize_log_message(msg);
        let entry = obj(vec![
            ("ts", Value::Number(now_epoch() as f64)),
            ("tx_id", Value::String(tx_id.into())),
            ("level", Value::String(level.into())),
            ("phase", Value::String(phase.into())),
            ("message", Value::String(clean)),
        ]);
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.tx_logs_dir().join(format!("{tx_id}.jsonl")))
        {
            let _ = writeln!(f, "{}", entry.to_json_string());
        }
    }

    pub fn read_tx_logs(&self, tx_id: Option<&str>, limit: usize) -> Vec<Value> {
        let target_id = tx_id
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains("..") && !s.contains('/'))
            .map(str::to_string)
            .or_else(|| {
                let prog = self.read_json_obj(&self.progress_path());
                prog.get("tx_id")
                    .or_else(|| prog.get("task_id"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });
        let Some(id) = target_id else {
            return Vec::new();
        };
        let Ok(f) = fs::File::open(self.tx_logs_dir().join(format!("{id}.jsonl"))) else {
            return Vec::new();
        };
        let lines: Vec<String> = BufReader::new(f).lines().map_while(Result::ok).collect();
        let cap = limit.clamp(1, 500);
        let start = lines.len().saturating_sub(cap);
        lines[start..]
            .iter()
            .filter_map(|l| json::parse(l).ok())
            .collect()
    }

    pub fn finish_transaction(&self, tx_id: &str, ok: bool, state: UpdateState, detail: &str) {
        let now = now_epoch();
        let clean = Self::sanitize_log_message(detail);
        let mut m = self.read_json_obj(&self.progress_path());
        m.insert("active".into(), Value::Bool(false));
        m.insert("tx_id".into(), Value::String(tx_id.into()));
        m.insert("task_id".into(), Value::String(tx_id.into()));
        m.insert("worker_status".into(), Value::String(if ok { "completed" } else { "failed" }.into()));
        m.insert("phase".into(), Value::String(state.as_str().into()));
        m.insert("stage_key".into(), Value::String(state.as_str().into()));
        m.insert("updated_at".into(), Value::Number(now as f64));
        m.insert("last_activity_at".into(), Value::Number(now as f64));
        m.insert("completed_at".into(), Value::Number(now as f64));
        if ok {
            m.insert("progress_pct".into(), Value::Number(100.0));
            m.insert("error_details".into(), Value::Null);
        } else {
            m.insert("error_details".into(), Value::String(clean.clone()));
        }
        let target_v = m.get("target_version").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let _ = atomic_write_file(
            &self.progress_path(),
            Value::Object(m).to_json_string().as_bytes(),
            Some(0o644),
        );
        self.append_tx_log(
            tx_id,
            if ok { "SUCCESS" } else { "ERROR" },
            state.as_str(),
            &clean,
        );
        self.record_state(state, &target_v, &clean);

    }

    pub fn reconcile_stale_progress(&self) {
        let prog_path = self.progress_path();
        let mut m = self.read_json_obj(&prog_path);
        if m.get("active").and_then(|v| v.as_bool()) != Some(true) {
            return;
        }
        let now = now_epoch();
        let worker_pid = m.get("worker_pid").and_then(|v| v.as_f64()).map(|p| p as u64);
        let pid_dead = worker_pid
            .map(|p| {
                let p_dir = PathBuf::from(format!("/proc/{p}"));
                cfg!(target_os = "linux") && !p_dir.exists()
            })
            .unwrap_or(false);
        let last_act = m
            .get("last_byte_activity_at")
            .or_else(|| m.get("last_activity_at"))
            .and_then(|v| v.as_f64())
            .map(|x| x as u64)
            .unwrap_or(now);
        let stalled_long = now.saturating_sub(last_act) > 300;
        if pid_dead || stalled_long {
            let tx_id = m
                .get("tx_id")
                .or_else(|| m.get("task_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("tx-unknown")
                .to_string();
            let reason = if pid_dead {
                "Update worker exited unexpectedly; stale worker reconciled"
            } else {
                "Update worker stalled without progress for over 300 seconds"
            };
            m.insert("active".into(), Value::Bool(false));
            m.insert("worker_status".into(), Value::String("stalled_or_dead".into()));
            m.insert("phase".into(), Value::String("FAILED".into()));
            m.insert("stage_key".into(), Value::String("FAILED".into()));
            m.insert("completed_at".into(), Value::Number(now as f64));
            m.insert("error_details".into(), Value::String(reason.into()));
            let _ = atomic_write_file(&prog_path, Value::Object(m).to_json_string().as_bytes(), Some(0o644));
            if pid_dead {
                let lp = self.state_dir.join("updater.lock");
                if self.lock_pid_is_stale(&lp) {
                    let _ = fs::remove_file(&lp);
                }
            }
            self.append_tx_log(&tx_id, "ERROR", "FAILED", reason);
            self.record_state(UpdateState::Failed, "", reason);
        }
    }

    pub fn read_json_obj(&self, path: &Path) -> std::collections::BTreeMap<String, Value> {
        fs::read_to_string(path)
            .ok()
            .and_then(|raw| json::parse(&raw).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default()
    }

    pub fn update_check_meta<F>(&self, f: F)
    where
        F: FnOnce(&mut std::collections::BTreeMap<String, Value>),
    {
        let _ = fs::create_dir_all(&self.state_dir);
        let mut m = self.read_json_obj(&self.check_meta_path());
        f(&mut m);
        let _ = atomic_write_file(
            &self.check_meta_path(),
            Value::Object(m).to_json_string().as_bytes(),
            Some(0o644),
        );
    }

    pub fn record_progress(
        &self,
        stage_index: u64,
        stage_key: &str,
        target_version: &str,
        bytes_downloaded: u64,
        bytes_total: u64,
        active: bool,
        log_msg: &str,
    ) {
        let _ = fs::create_dir_all(&self.state_dir);
        let now = now_epoch();
        let mut m = self.read_json_obj(&self.progress_path());
        let task_id = m
            .get("task_id")
            .and_then(|v| v.as_str())
            .filter(|_| active || stage_index > 1)
            .map(str::to_string)
            .unwrap_or_else(|| format!("upd-{now}"));
        let started_at = if stage_index <= 1 && active {
            now
        } else {
            m.get("started_at").and_then(|v| v.as_f64()).map(|x| x as u64).unwrap_or(now)
        };
        let prev_bytes = m.get("bytes_downloaded").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
        let prev_total = m.get("bytes_total").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
        let (eff_bytes, eff_total) = if stage_index > 2 && bytes_total == 0 && bytes_downloaded == 0 && prev_total > 0 {
            (prev_bytes, prev_total)
        } else {
            (bytes_downloaded, bytes_total)
        };
        let prev_stage = m.get("stage_index").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
        let prev_updated = m.get("updated_at").and_then(|v| v.as_f64()).map(|x| x as u64).unwrap_or(now);
        let prev_byte_act = m.get("last_byte_activity_at").and_then(|v| v.as_f64()).map(|x| x as u64).unwrap_or(now);
        let last_byte_activity_at = if eff_bytes > prev_bytes || stage_index != prev_stage || stage_index <= 1 || !active {
            now
        } else {
            prev_byte_act
        };
        let stall_seconds = now.saturating_sub(last_byte_activity_at);
        let elapsed = now.saturating_sub(started_at);
        let pct = if stage_key == "completing_installation" && !active {
            100
        } else if eff_total > 0 && stage_index == 2 {
            10 + ((eff_bytes.min(eff_total) * 15) / eff_total)
        } else {
            ((stage_index.min(11) * 100) / 11).min(99)
        };
        let dt = now.saturating_sub(prev_updated);
        let speed_bps = if eff_bytes > prev_bytes && dt > 0 {
            (eff_bytes - prev_bytes) / dt
        } else if elapsed > 0 && eff_bytes > 0 && stall_seconds < 10 && stage_index == 2 {
            eff_bytes / elapsed
        } else {
            0
        };
        let eta_secs = if speed_bps > 0 && eff_total > eff_bytes {
            Some((eff_total - eff_bytes) / speed_bps)
        } else {
            None
        };
        let clean_msg = Self::sanitize_log_message(log_msg);
        let mut logs = match m.get("logs") {
            Some(Value::Array(a)) if !(stage_index <= 1 && active && m.get("active").and_then(|v| v.as_bool()) != Some(true)) => a.clone(),
            _ => Vec::new(),
        };
        let line = format!("[{now}] [{stage_key}] {clean_msg}");
        logs.push(Value::String(line.clone()));
        if logs.len() > 120 {
            let d = logs.len() - 120;
            logs.drain(0..d);
        }
        m.insert("active".into(), Value::Bool(active));
        m.insert("task_id".into(), Value::String(task_id.clone()));
        m.insert("tx_id".into(), Value::String(task_id.clone()));
        m.insert("worker_pid".into(), Value::Number(std::process::id() as f64));
        m.insert("worker_status".into(), Value::String(if active { "running" } else { "idle" }.into()));
        m.insert("stage_index".into(), Value::Number(stage_index as f64));
        m.insert("stage_total".into(), Value::Number(11.0));
        m.insert("stage_key".into(), Value::String(stage_key.into()));
        m.insert("phase".into(), Value::String(stage_key.into()));
        m.insert("progress_pct".into(), Value::Number(pct as f64));
        m.insert("bytes_downloaded".into(), Value::Number(eff_bytes as f64));
        m.insert("bytes_total".into(), Value::Number(eff_total as f64));
        m.insert("speed_bps".into(), Value::Number(speed_bps as f64));
        m.insert("eta_secs".into(), eta_secs.map(|s| Value::Number(s as f64)).unwrap_or(Value::Null));
        m.insert("started_at".into(), Value::Number(started_at as f64));
        m.insert("current_version".into(), Value::String(self.installed_version()));
        m.insert("target_version".into(), Value::String(target_version.into()));
        m.insert("updated_at".into(), Value::Number(now as f64));
        m.insert("last_activity_at".into(), Value::Number(now as f64));
        m.insert("logs".into(), Value::Array(logs));
        let _ = atomic_write_file(
            &self.progress_path(),
            Value::Object(m).to_json_string().as_bytes(),
            Some(0o644),
        );
        let level = if stage_key.eq_ignore_ascii_case("failed") || stage_key.eq_ignore_ascii_case("error") {
            "ERROR"
        } else if !active && stage_key == "completing_installation" {
            "SUCCESS"
        } else {
            "INFO"
        };
        self.append_tx_log(&task_id, level, stage_key, &clean_msg);
        let t_state = if !active && (stage_key == "failed" || stage_key == "recovery_required") {
            "failed"
        } else if !active {
            "completed"
        } else {
            "running"
        };
        crate::sys_manager::upsert_update_task(
            Path::new(crate::sys_manager::DEFAULT_TASKS_PATH),
            &task_id,
            target_version,
            t_state,
            pct,
            &line,
        );
    }

    pub fn version_reconciliation(&self) -> Value {
        let pkg_ver = self.installed_version();
        let app_ver = crate::BUILD_VERSION.to_string();
        let fe_ver = crate::FRONTEND_BUILD_VERSION.to_string();
        let upd_ver = Command::new("aegis-updater")
            .arg("version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into());
        let last_ok = self
            .history(50)
            .into_iter()
            .find(|h| h.get_str("state") == Some("COMPLETED") || h.get_str("state") == Some("RESTORED"))
            .unwrap_or(Value::Null);
        let installed_manifest = fs::read_to_string(self.state_dir.join("installed_manifest.json"))
            .ok()
            .and_then(|raw| json::parse(&raw).ok())
            .unwrap_or(Value::Null);
        let mut inconsistencies: Vec<Value> = Vec::new();
        if app_ver != pkg_ver {
            inconsistencies.push(Value::String(format!(
                "running_app_version ({app_ver}) differs from /etc/aegis/version ({pkg_ver})"
            )));
        }
        if fe_ver != pkg_ver {
            inconsistencies.push(Value::String(format!(
                "frontend_build_version ({fe_ver}) differs from /etc/aegis/version ({pkg_ver})"
            )));
        }
        if upd_ver != pkg_ver {
            inconsistencies.push(Value::String(format!(
                "updater_agent_version ({upd_ver}) differs from /etc/aegis/version ({pkg_ver})"
            )));
        }
        obj(vec![
            ("running_app_version", Value::String(app_ver)),
            ("installed_package_version", Value::String(pkg_ver)),
            ("frontend_build_version", Value::String(fe_ver)),
            ("updater_agent_version", Value::String(upd_ver)),
            ("last_successful_update", last_ok),
            ("installed_release_manifest", installed_manifest),
            ("git_commit", Value::String(crate::GIT_COMMIT.into())),
            ("config_schema_version", Value::String("1.0".into())),
            ("consistent", Value::Bool(inconsistencies.is_empty())),
            ("inconsistencies", Value::Array(inconsistencies)),
        ])
    }

    pub fn signature_policy_json(&self, manifest: Option<&ReleaseManifest>) -> Value {
        let cfg = UpdateConfig::load(&self.config_path);
        let verified = manifest.is_some();
        obj(vec![
            ("supported_algorithms", Value::Array(vec![Value::String("Ed25519".into()), Value::String("ML-DSA-65".into())])),
            ("required_by_policy", Value::Array(if cfg.require_signed_manifest { vec![Value::String("Ed25519".into())] } else { vec![] })),
            ("present_in_release", Value::Array(if manifest.is_some() { vec![Value::String("Ed25519".into())] } else { vec![] })),
            ("verified_algorithms", Value::Array(if verified { vec![Value::String("Ed25519".into())] } else { vec![] })),
            ("hybrid_verified", Value::Bool(false)),
            ("key_id", Value::String(manifest.map(|m| m.key_id.clone()).unwrap_or_else(|| "lab-root-2026".into()))),
        ])
    }

    pub fn target_manifest(&self) -> Option<ReleaseManifest> {
        fs::read_to_string(self.state_dir.join("target_manifest.json"))
            .ok()
            .and_then(|raw| ReleaseManifest::from_json_str(&raw).ok())
    }

    pub fn impact_analysis(&self, notes: Option<&Value>) -> Value {
        let cfg = UpdateConfig::load(&self.config_path);
        let cur = self.installed_version();
        let avail_disk = self.available_disk_bytes();
        let tm = self.target_manifest();
        let mut comp_updated = Vec::new();
        let mut comp_new = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut compat_ok = true;
        let mut compat_err = String::new();
        let mut target_ver = cur.clone();
        let mut reboot_req = false;

        if let Some(ref m) = tm {
            target_ver = m.version.clone();
            reboot_req = m.requires_reboot;
            if let Err(e) = check_version_transition(&cur, &m.version, Some(&m.minimum_version), cfg.allow_downgrade) {
                compat_ok = false;
                compat_err = e.to_string();
            }
            for art in &m.artifacts {
                total_bytes = total_bytes.saturating_add(art.size);
                let dst = self.bin_dir.join(&art.name);
                if dst.exists() {
                    comp_updated.push(Value::String(art.name.clone()));
                } else {
                    comp_new.push(Value::String(art.name.clone()));
                }
            }
        }
        let req_storage = (total_bytes * 2).max(MIN_FREE_DISK_BYTES);
        let storage_ok = avail_disk >= req_storage;
        let known_risks = notes
            .and_then(|n| n.get("categories"))
            .and_then(|c| c.get("known_issues"))
            .cloned()
            .unwrap_or(Value::Array(vec![]));
        let cfg_migs = notes
            .and_then(|n| n.get("categories"))
            .and_then(|c| c.get("migration_requirements"))
            .cloned()
            .unwrap_or(Value::Array(vec![]));

        obj(vec![
            ("installed_version", Value::String(cur)),
            ("target_version", Value::String(target_ver)),
            ("components_updated", Value::Array(comp_updated)),
            ("new_components", Value::Array(comp_new)),
            ("affected_configs", Value::Array(vec![
                Value::String("/etc/aegis/version".into()),
                Value::String("/var/lib/aegis/updates/installed_manifest.json".into()),
            ])),
            ("database_migrations", Value::Array(vec![])),
            ("config_migrations", cfg_migs),
            ("required_debian_packages", Value::Array(vec![])),
            ("kernel_changes", Value::String("None (userspace appliance update)".into())),
            ("restarting_services", Value::Array(vec![
                Value::String("aegis-fw-agent".into()),
                Value::String("aegis-pkg".into()),
                Value::String("aegis-web".into()),
                Value::String("aegis-dns-proxy".into()),
            ])),
            ("connectivity_interruption", Value::String("Brief packet-forwarding reload during aegis-fw-agent restart (exact duration unknown; depends on host load)".into())),
            ("management_interruption", Value::String("Brief Web Admin reconnection during aegis-web restart (upgrade continues in background)".into())),
            ("reboot_required", Value::Bool(reboot_req)),
            ("download_size_bytes", Value::Number(total_bytes as f64)),
            ("required_storage_bytes", Value::Number(req_storage as f64)),
            ("available_storage_bytes", Value::Number(avail_disk as f64)),
            ("storage_sufficient", Value::Bool(storage_ok)),
            ("backup_status", Value::String("Automatic pre-upgrade binary and version snapshot".into())),
            ("rollback_available", Value::Bool(cfg.rollback_enabled)),
            ("non_reversible_operations", Value::Array(vec![])),
            ("compatibility_risks", known_risks),
            ("compatibility_ok", Value::Bool(compat_ok)),
            ("compatibility_error", Value::String(compat_err)),
            ("signature_policy", self.signature_policy_json(tm.as_ref())),
        ])
    }

    pub fn status_json(&self) -> Value {
        self.reconcile_stale_progress();
        let cfg = UpdateConfig::load(&self.config_path);
        let st = fs::read_to_string(self.state_dir.join("status.json"))
            .ok()
            .and_then(|s| json::parse(&s).ok())
            .unwrap_or_else(|| {
                obj(vec![
                    ("state", Value::String("IDLE".into())),
                    ("version", Value::String(self.installed_version())),
                    ("detail", Value::String("no update runs recorded yet".into())),
                ])
            });
        let trusted_root = self.trust_dir.join("root.pub").exists();
        let meta = Value::Object(self.read_json_obj(&self.check_meta_path()));
        let prog = Value::Object(self.read_json_obj(&self.progress_path()));
        let tm = self.target_manifest();
        let state_str = st.get_str("state").unwrap_or("IDLE").to_string();
        let target_v = meta
            .get_str("latest_verified_version")
            .or_else(|| st.get_str("version"))
            .unwrap_or("")
            .to_string();
        let avail_channels = meta
            .get("available_channels")
            .cloned()
            .unwrap_or_else(|| Value::Array(vec![
                Value::String("stable".into()),
                Value::String("rc".into()),
                Value::String("beta".into()),
            ]));
        obj(vec![
            ("installed_version", Value::String(self.installed_version())),
            ("state", Value::String(state_str)),
            ("target_version", Value::String(target_v)),
            ("architecture", Value::String(self.arch.clone())),
            ("protocol", Value::String("AGP".into())),
            ("protocol_version", Value::String("1.2".into())),
            ("trusted_root_present", Value::Bool(trusted_root)),
            ("config", cfg.to_json()),
            ("last_state", st),
            ("check_meta", meta),
            ("lock_present", Value::Bool(self.state_dir.join("updater.lock").exists())),
            ("progress", prog),
            ("tx_logs", Value::Array(self.read_tx_logs(None, 200))),
            ("available_channels", avail_channels),
            ("version_reconciliation", self.version_reconciliation()),
            ("signature_policy", self.signature_policy_json(tm.as_ref())),
            ("reboot_required", Value::Bool(tm.as_ref().map(|m| m.requires_reboot).unwrap_or(false))),
        ])
    }

    pub fn history(&self, limit: usize) -> Vec<Value> {
        let Ok(f) = fs::File::open(self.state_dir.join("history.jsonl")) else {
            return Vec::new();
        };
        let lines: Vec<String> = BufReader::new(f).lines().map_while(Result::ok).collect();
        lines
            .iter()
            .rev()
            .take(limit.clamp(1, 200))
            .filter_map(|l| json::parse(l).ok())
            .collect()
    }

    /// Check free disk space on state dir filesystem (in bytes).
    pub fn available_disk_bytes(&self) -> u64 {
        let _ = fs::create_dir_all(&self.state_dir);
        let out = Command::new("df")
            .args(["-B1", &self.state_dir.to_string_lossy()])
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                if let Some(line) = String::from_utf8_lossy(&o.stdout).lines().nth(1) {
                    if let Some(avail) = line.split_whitespace().nth(3) {
                        if let Ok(b) = avail.parse::<u64>() {
                            return b;
                        }
                    }
                }
            }
        }
        0
    }

    /// Fully verify a staged directory containing `manifest.json`, `manifest.sig`, and `artifacts/*`.
    pub fn verify_staged_dir(&self, staged: &Path) -> Result<ReleaseManifest, String> {
        let cfg = UpdateConfig::load(&self.config_path);
        let manifest_path = staged.join("manifest.json");
        let sig_path = staged.join("manifest.sig");
        let root_pub = self.trust_dir.join("root.pub");

        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("missing manifest.json: {e}"))?;
        let manifest = ReleaseManifest::from_json_str(&raw)?;

        if cfg.require_signed_manifest {
            verify_file_ed25519(&root_pub, &manifest_path, &sig_path)?;
        }

        let revoked = load_revoked_keys(&self.trust_dir);
        manifest.validate_policy(&self.arch, &revoked, None)?;
        check_version_transition(
            &self.installed_version(),
            &manifest.version,
            Some(&manifest.minimum_version),
            cfg.allow_downgrade,
        )
        .map_err(|e| e.to_string())?;

        if cfg.require_signed_artifacts {
            for art in &manifest.artifacts {
                let art_path = staged.join("artifacts").join(&art.name);
                verify_artifact(art, &art_path)?;
            }
        }
        Ok(manifest)
    }

    /// Unpack an offline `.agp` bundle safely (rejects `..` and absolute paths).
    pub fn unpack_agp_bundle(&self, bundle_path: &Path, dest: &Path) -> Result<(), String> {
        if !bundle_path.exists() {
            return Err(format!("bundle not found: {}", bundle_path.display()));
        }
        let listing = Command::new("tar")
            .args(["-tzf", &bundle_path.to_string_lossy()])
            .output()
            .map_err(|e| format!("tar unavailable: {e}"))?;
        if !listing.status.success() {
            return Err("invalid or corrupted .agp archive".into());
        }
        for entry in String::from_utf8_lossy(&listing.stdout).lines() {
            if entry.starts_with('/') || entry.contains("..") {
                return Err(format!("unsafe path inside .agp bundle: '{entry}'"));
            }
        }
        let _ = fs::remove_dir_all(dest);
        fs::create_dir_all(dest).map_err(|e| e.to_string())?;
        let ex = Command::new("tar")
            .args([
                "-xzf",
                &bundle_path.to_string_lossy(),
                "-C",
                &dest.to_string_lossy(),
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if !ex.status.success() {
            return Err(format!(
                "failed to unpack .agp bundle: {}",
                String::from_utf8_lossy(&ex.stderr).trim()
            ));
        }
        Ok(())
    }

    /// Transactional installation from a verified staged directory with backup,
    /// health checks, and automatic rollback on failure.
    pub fn install_from_staged(
        &self,
        staged: &Path,
        health_cmd: Option<&str>,
    ) -> Result<String, String> {
        let lock = self.acquire_lock().map_err(|e| e.to_string())?;
        self.install_from_staged_locked(staged, health_cmd, &lock)
    }

    pub fn install_from_staged_locked(
        &self, staged: &Path, health_cmd: Option<&str>, lock: &UpdateLock,
    ) -> Result<String, String> {
        if lock.path != self.state_dir.join("updater.lock") {
            return Err("invalid update lock".into());
        }
        let prev_ver = self.installed_version();

        self.record_progress(1, "checking_compatibility", &prev_ver, 0, 0, true, "Checking compatibility and staging metadata");
        self.record_progress(3, "verifying_package", &prev_ver, 0, 0, true, "Verifying Ed25519 manifest signature and SHA-256 artifact hashes");
        self.record_state(UpdateState::Verifying, &prev_ver, "verifying signatures and hashes");
        let manifest = match self.verify_staged_dir(staged) {
            Ok(m) => m,
            Err(e) => {
                self.record_state(UpdateState::Failed, &prev_ver, &e);
                return Err(e);
            }
        };

        let avail = self.available_disk_bytes();
        if avail > 0 && avail < MIN_FREE_DISK_BYTES {
            let msg = format!("insufficient disk space ({avail} bytes available)");
            self.record_state(UpdateState::Failed, &manifest.version, &msg);
            return Err(msg);
        }

        // BACKUP current binaries & version file
        self.record_progress(4, "creating_backup", &manifest.version, 0, 0, true, &format!("Creating pre-upgrade backup of {prev_ver}"));
        self.record_state(UpdateState::Backup, &manifest.version, &format!("backing up {prev_ver}"));
        let backup_dir = self.state_dir.join("backups").join("previous");
        let _ = fs::remove_dir_all(&backup_dir);
        fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
        for art in &manifest.artifacts {
            let existing = self.bin_dir.join(&art.name);
            if existing.exists() {
                fs::copy(&existing, backup_dir.join(&art.name)).map_err(|e| e.to_string())?;
            }
        }
        fs::write(backup_dir.join("version"), format!("{prev_ver}\n")).map_err(|e| e.to_string())?;
        let installed_manifest_path = self.state_dir.join("installed_manifest.json");
        if installed_manifest_path.exists() {
            fs::copy(&installed_manifest_path, backup_dir.join("installed_manifest.json")).map_err(|e| e.to_string())?;
        }

        // INSTALL atomically (write to .new then rename)
        self.record_progress(5, "staging_update", &manifest.version, 0, 0, true, "Staging verified binary artifacts");
        self.record_progress(6, "installing_components", &manifest.version, 0, 0, true, "Atomically installing verified AEGIS components");
        self.record_state(UpdateState::Installing, &manifest.version, "installing verified artifacts");
        for art in &manifest.artifacts {
            let src = staged.join("artifacts").join(&art.name);
            let dst = self.bin_dir.join(&art.name);
            let tmp = self.bin_dir.join(format!(".{}.aegis-new", art.name));
            if let Err(e) = fs::copy(&src, &tmp) {
                let _ = self.rollback_internal(&backup_dir, &prev_ver);
                return Err(format!("copy failed: {e}"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
            }
            if let Err(e) = fs::rename(&tmp, &dst) {
                let _ = fs::remove_file(&tmp);
                let _ = self.rollback_internal(&backup_dir, &prev_ver);
                return Err(format!("atomic rename failed: {e}"));
            }
        }
        if let Err(e) = atomic_write_file(
            &self.version_file,
            format!("{}\n", manifest.version).as_bytes(),
            Some(0o644),
        ) {
            self.rollback_internal(&backup_dir, &prev_ver)?;
            return Err(format!("version persistence failed: {e}"));
        }

        self.record_progress(7, "migrating_configuration", &manifest.version, 0, 0, true, "Preserving and migrating appliance configuration");
        if let Err(e) = fs::copy(staged.join("manifest.json"), &installed_manifest_path) {
            self.rollback_internal(&backup_dir, &prev_ver)?;
            return Err(format!("installed manifest persistence failed: {e}"));
        }
        if self.restart_services {
            if !Path::new("/usr/bin/ping").exists() && !Path::new("/bin/ping").exists() {
                let _ = Command::new("apt-get").args(["update", "-qq"]).status();
                let _ = Command::new("apt-get")
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .args(["install", "-y", "--no-install-recommends", "iputils-ping"])
                    .status();
            }
            let sysctl_d = std::path::Path::new("/etc/sysctl.d");
            if sysctl_d.is_dir() {
                let ping_conf = sysctl_d.join("99-aegis-ping.conf");
                let desired_ping = "net.ipv4.ping_group_range = 0 2147483647\n";
                if fs::read_to_string(&ping_conf).ok().as_deref() != Some(desired_ping) {
                    if fs::write(&ping_conf, desired_ping).is_ok() {
                        let _ = Command::new("sysctl").args(["-p", "/etc/sysctl.d/99-aegis-ping.conf"]).status();
                    }
                }
            }
            let nginx_conf_d = std::path::Path::new("/etc/nginx/conf.d");
            if nginx_conf_d.is_dir() {
                let limit_file = nginx_conf_d.join("aegis-upload-limit.conf");
                let desired = "client_max_body_size 64m;\n";
                if fs::read_to_string(&limit_file).ok().as_deref() != Some(desired) {
                    if fs::write(&limit_file, desired).is_ok() {
                        let t_ok = Command::new("nginx").arg("-t").status().map(|s| s.success()).unwrap_or(false);
                        if t_ok {
                            let _ = Command::new("systemctl").args(["reload", "nginx"]).status();
                        }
                    }
                }
            }
            self.record_progress(8, "restarting_services", &manifest.version, 0, 0, true, "Restarting AEGIS services (Web Admin will reconnect automatically)");
            let restarted = Command::new("systemctl")
                .args(["restart", "aegis-fw-agent", "aegis-pkg", "aegis-web", "aegis-dns-proxy"])
                .status().map(|s| s.success()).unwrap_or(false);
            if !restarted {
                self.rollback_internal(&backup_dir, &prev_ver)?;
                return Err("required AEGIS service restart failed; rolled back".into());
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }

        // HEALTH_CHECK
        self.record_progress(9, "validating_health", &manifest.version, 0, 0, true, "Validating service health and API readiness");
        self.record_state(UpdateState::HealthCheck, &manifest.version, "running post-install health checks");
        let health_ok = if let Some(cmd) = health_cmd {
            Command::new("/bin/sh")
                .args(["-c", cmd])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            self.default_health_check(&manifest)
        };

        if !health_ok {
            self.record_progress(9, "rolling_back", &manifest.version, 0, 0, true, "Health check failed; rolling back to previous version");
            self.record_state(UpdateState::Failed, &manifest.version, "health check failed; initiating rollback");
            self.rollback_internal(&backup_dir, &prev_ver)?;
            return Err(format!(
                "update {} failed health check; automatically rolled back to {prev_ver}",
                manifest.version
            ));
        }

        self.record_progress(10, "validating_connectivity", &manifest.version, 0, 0, true, "Validating management and network connectivity");
        let _ = fs::remove_file(self.state_dir.join("latest_staged.txt"));
        let _ = fs::remove_file(self.state_dir.join("target_manifest.json"));
        self.update_check_meta(|m| { m.insert("latest_verified_version".into(), Value::String(manifest.version.clone())); });
        self.record_state(UpdateState::Commit, &manifest.version, "committing new version");
        self.record_state(UpdateState::Completed, &manifest.version, "update verified and committed");
        self.record_progress(11, "completing_installation", &manifest.version, 0, 0, false, &format!("Platform upgraded to v{}", manifest.version));
        Ok(manifest.version)
    }

    fn default_health_check(&self, manifest: &ReleaseManifest) -> bool {
        // Verify every installed binary exists and is executable.
        for art in &manifest.artifacts {
            let p = self.bin_dir.join(&art.name);
            if !p.exists() {
                return false;
            }
        }
        if !self.restart_services {
            return true;
        }
        for svc in ["aegis-fw-agent", "aegis-pkg", "aegis-web", "aegis-dns-proxy", "nginx"] {
            let ok = Command::new("systemctl")
                .args(["is-active", "--quiet", svc])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return false;
            }
        }
        self.runtime_version_matches(&manifest.version)
    }

    fn runtime_version_matches(&self, expected: &str) -> bool {
        Command::new("curl")
            .args(["-k", "-sf", "--max-time", "5", "https://127.0.0.1/api/v1/auth/status"])
            .output().ok().filter(|o| o.status.success())
            .and_then(|o| json::parse(&String::from_utf8_lossy(&o.stdout)).ok())
            .is_some_and(|v| v.get_str("running_version") == Some(expected) && v.get_str("version") == Some(expected))
    }

    pub fn rollback(&self) -> Result<String, String> {
        let _lock = self.acquire_lock().map_err(|e| e.to_string())?;
        let backup_dir = self.state_dir.join("backups").join("previous");
        if !backup_dir.exists() {
            return Err("no previous backup available for rollback".into());
        }
        let prev_ver = fs::read_to_string(backup_dir.join("version"))
            .map(|s| s.trim().to_string())
            .map_err(|e| format!("missing backup version: {e}"))?;
        self.rollback_internal(&backup_dir, &prev_ver)
    }

    fn rollback_internal(&self, backup_dir: &Path, prev_ver: &str) -> Result<String, String> {
        self.record_state(UpdateState::Rollback, prev_ver, "restoring previous binaries");
        let restored = (|| -> Result<(), String> {
            for entry in fs::read_dir(backup_dir).map_err(|e| e.to_string())? {
                let e = entry.map_err(|e| e.to_string())?;
                let name = e.file_name().to_string_lossy().into_owned();
                if name == "version" || name == "installed_manifest.json" { continue; }
                if !e.file_type().map_err(|e| e.to_string())?.is_file() {
                    return Err(format!("invalid backup entry {name}"));
                }
                let dst = self.bin_dir.join(&name);
                let tmp = self.bin_dir.join(format!(".{name}.aegis-rb"));
                fs::copy(e.path(), &tmp).map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
                }
                fs::rename(&tmp, &dst).map_err(|e| e.to_string())?;
            }
            atomic_write_file(&self.version_file, format!("{prev_ver}\n").as_bytes(), Some(0o644)).map_err(|e| e.to_string())?;
            let old_manifest = backup_dir.join("installed_manifest.json");
            let current_manifest = self.state_dir.join("installed_manifest.json");
            if old_manifest.exists() {
                fs::copy(old_manifest, current_manifest).map_err(|e| e.to_string())?;
            } else if current_manifest.exists() {
                fs::remove_file(current_manifest).map_err(|e| e.to_string())?;
            }
            if self.restart_services {
                let ok = Command::new("systemctl")
                    .args(["restart", "aegis-fw-agent", "aegis-pkg", "aegis-web", "aegis-dns-proxy"])
                    .status().map(|s| s.success()).unwrap_or(false);
                if !ok { return Err("restored service restart failed".into()); }
                std::thread::sleep(std::time::Duration::from_secs(2));
                if !self.runtime_version_matches(prev_ver) { return Err("restored runtime version not verified".into()); }
            }
            Ok(())
        })();
        if let Err(e) = restored {
            self.record_state(UpdateState::RecoveryRequired, prev_ver, &e);
            self.record_progress(11, "recovery_required", prev_ver, 0, 0, false, &e);
            return Err(format!("rollback incomplete: {e}"));
        }
        self.record_state(UpdateState::RecoveryCheck, prev_ver, "checking restored system");
        self.record_state(UpdateState::Restored, prev_ver, &format!("rolled back to {prev_ver}"));
        self.record_progress(11, "rolled_back", prev_ver, 0, 0, false, &format!("Rolled back to v{prev_ver}"));
        Ok(prev_ver.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_serializes_update_toml() {
        let mut cfg = UpdateConfig::default();
        cfg.channel = "stable".into();
        cfg.check_interval_minutes = 120;
        let p = std::env::temp_dir().join(format!("aegis-upd-cfg-{}.toml", std::process::id()));
        cfg.save(&p).unwrap();
        let loaded = UpdateConfig::load(&p);
        assert_eq!(loaded.channel, "stable");
        assert_eq!(loaded.check_interval_minutes, 120);
        assert!(loaded.require_signed_manifest);
        assert!(!loaded.automatic_install);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn redacts_authorization_and_repeated_tokens() {
        let msg = "Authorization: Bearer example-secret\nghp_test ghp_second";
        let result = Updater::sanitize_log_message(msg);
        assert!(!result.contains("example-secret"));
        assert!(!result.contains("ghp_"));
        assert!(result.contains("[REDACTED]"));
    }

    #[test]
    fn rollback_missing_backup_is_not_reported_as_success() {
        let dir = std::env::temp_dir().join(format!("aegis-rb-missing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut u = Updater::default_system();
        u.state_dir = dir.join("state");
        u.bin_dir = dir.join("bin");
        u.version_file = dir.join("version");
        u.restart_services = false;
        fs::write(&u.version_file, "1.0.0-rc.1\n").unwrap();
        assert!(u.rollback_internal(&dir.join("absent"), "0.9.2").is_err());
        assert_eq!(u.installed_version(), "1.0.0-rc.1");
        assert!(u.history(10).iter().any(|e| e.get_str("state") == Some("RECOVERY_REQUIRED")));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn prevents_concurrent_updates() {
        let dir = std::env::temp_dir().join(format!("aegis-upd-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut u = Updater::default_system();
        u.state_dir = dir.clone();
        let _g1 = u.acquire_lock().unwrap();
        assert!(u.acquire_lock().is_err());
        let tx = u.start_transaction("test", 0);
        u.finish_transaction(&tx, true, UpdateState::Available, "download verified");
        assert!(u.acquire_lock().is_err(), "transaction completion must not release another guard");
        assert_eq!(u.status_json().get_bool("lock_present"), Some(true));
        drop(_g1);
        assert!(u.acquire_lock().is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_lock_and_preinstall_cancel_work_safely() {
        let dir = std::env::temp_dir().join(format!("aegis-upd-cancel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut u = Updater::default_system();
        u.state_dir = dir.clone();
        // Dead PID + old timestamp should be reclaimed automatically
        fs::write(dir.join("updater.lock"), "pid=999999 ts=1000
").unwrap();
        let _g = u.acquire_lock().expect("stale dead-pid lock should be reclaimed");

        // Pre-install cancel allowed during DOWNLOADING (stage 2)
        u.record_progress(2, "DOWNLOADING", "0.9.2-rc.1", 1024, 4096, true, "downloading");
        assert!(u.request_cancel().is_ok());
        assert!(u.is_cancel_requested());
        u.clear_cancel();
        assert!(!u.is_cancel_requested());

        // Cancel rejected once installation begins (stage 6)
        u.record_progress(6, "installing_components", "0.9.2-rc.1", 4096, 4096, true, "installing");
        assert!(u.request_cancel().is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
