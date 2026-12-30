//! Transactional nftables firewall manager with exclusive locking, kernel
//! pre-validation, known-good snapshots, timed confirmation and automatic rollback.

use crate::json::{self, obj, Value};
use crate::nft::{diff_rulesets, render_policy, validate_table_name};
use crate::policy::FirewallPolicy;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_CONFIRM_SECS: u64 = 30;
pub const NFT_BIN: &str = "/usr/sbin/nft";

#[derive(Debug, Clone)]
pub struct PendingCommit {
    pub token: String,
    pub deadline_epoch: u64,
    pub previous_ruleset: String,
    pub candidate_ruleset: String,
}

#[derive(Debug, Clone)]
pub struct FirewallEngine {
    pub state_dir: PathBuf,
    pub table_name: String,
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_hex(bytes: usize) -> io::Result<String> {
    use std::io::Read;
    let mut f = fs::File::open("/dev/urandom")?;
    let mut buf = vec![0u8; bytes];
    f.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn atomic_write(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Exclusive lock guard created with `O_CREAT | O_EXCL` semantics.
pub struct LockGuard {
    path: PathBuf,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl FirewallEngine {
    pub fn new(state_dir: impl Into<PathBuf>, table_name: impl Into<String>) -> Self {
        Self {
            state_dir: state_dir.into(),
            table_name: table_name.into(),
        }
    }

    pub fn lock_path(&self) -> PathBuf {
        self.state_dir.join("firewall.lock")
    }

    pub fn active_nft_path(&self) -> PathBuf {
        self.state_dir.join("firewall.active.nft")
    }

    pub fn known_good_nft_path(&self) -> PathBuf {
        self.state_dir.join("firewall.known-good.nft")
    }

    pub fn pending_path(&self) -> PathBuf {
        self.state_dir.join("firewall.pending.json")
    }

    pub fn acquire_lock(&self) -> io::Result<LockGuard> {
        fs::create_dir_all(&self.state_dir)?;
        let lp = self.lock_path();
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lp)
            .map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "another firewall transaction is already in progress",
                    )
                } else {
                    e
                }
            })?;
        writeln!(f, "pid={} ts={}", std::process::id(), now_epoch())?;
        Ok(LockGuard { path: lp })
    }

    pub fn preview(&self, policy: &FirewallPolicy) -> Result<(String, String), String> {
        let candidate =
            render_policy(policy, &self.table_name).map_err(|e| format!("invalid policy: {e:?}"))?;
        let current = fs::read_to_string(self.active_nft_path()).unwrap_or_default();
        let diff = diff_rulesets(&current, &candidate);
        Ok((candidate, diff))
    }

    pub fn run_nft(batch: &str, check_only: bool) -> io::Result<()> {
        let mut cmd = Command::new(NFT_BIN);
        if check_only {
            cmd.arg("--check");
        }
        let mut child = cmd
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("nft stdin unavailable"))?
            .write_all(batch.as_bytes())?;
        let out = child.wait_with_output()?;
        if out.status.success() {
            Ok(())
        } else {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(io::Error::other(format!("nft failed: {msg}")))
        }
    }

    pub fn verify_kernel_table(&self) -> io::Result<String> {
        validate_table_name(&self.table_name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        let out = Command::new(NFT_BIN)
            .args(["list", "table", "inet", &self.table_name])
            .output()?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(io::Error::other("managed nftables table is not loaded"))
        }
    }

    /// Stage a new installation's first policy without touching the live kernel.
    /// Both snapshots must be absent; never replace the policy of an existing appliance.
    pub fn stage_initial(&self, policy: &FirewallPolicy) -> Result<(), String> {
        let _guard = self.acquire_lock().map_err(|e| e.to_string())?;
        let active = self.active_nft_path();
        let good = self.known_good_nft_path();
        if active.exists() || good.exists() || self.pending_path().exists() {
            return Err("initial firewall policy already exists".into());
        }
        let candidate = render_policy(policy, &self.table_name).map_err(|e| format!("invalid initial policy: {e:?}"))?;
        atomic_write(&good, candidate.as_bytes()).map_err(|e| e.to_string())?;
        if let Err(e) = atomic_write(&active, candidate.as_bytes()) {
            let _ = fs::remove_file(&good);
            return Err(e.to_string());
        }
        Ok(())
    }

    /// Atomically apply a validated policy with timed confirmation & rollback state.
    pub fn apply_with_rollback(
        &self,
        policy: &FirewallPolicy,
        confirm_secs: u64,
    ) -> Result<PendingCommit, String> {
        let _guard = self.acquire_lock().map_err(|e| e.to_string())?;
        if self.pending_path().exists() {
            return Err("a pending unconfirmed firewall commit already exists".into());
        }
        let candidate =
            render_policy(policy, &self.table_name).map_err(|e| format!("invalid policy: {e:?}"))?;
        Self::run_nft(&candidate, true).map_err(|e| format!("nft check failed: {e}"))?;

        let previous = fs::read_to_string(self.active_nft_path()).unwrap_or_default();
        if !previous.is_empty() {
            atomic_write(&self.known_good_nft_path(), previous.as_bytes())
                .map_err(|e| e.to_string())?;
        }

        // Atomic apply inside kernel.
        Self::run_nft(&candidate, false).map_err(|e| format!("nft apply failed: {e}"))?;

        let token = random_hex(16).map_err(|e| e.to_string())?;
        let deadline_epoch = now_epoch() + confirm_secs.max(1);
        let pending = PendingCommit {
            token: token.clone(),
            deadline_epoch,
            previous_ruleset: previous.clone(),
            candidate_ruleset: candidate.clone(),
        };
        let doc = obj(vec![
            ("token", Value::String(token)),
            ("deadline_epoch", Value::Number(deadline_epoch as f64)),
            ("previous_ruleset", Value::String(previous)),
            ("candidate_ruleset", Value::String(candidate.clone())),
        ]);
        atomic_write(&self.pending_path(), doc.to_json_string().as_bytes())
            .map_err(|e| e.to_string())?;
        atomic_write(&self.active_nft_path(), candidate.as_bytes()).map_err(|e| e.to_string())?;
        Ok(pending)
    }

    pub fn confirm(&self, token: &str) -> Result<(), String> {
        let _guard = self.acquire_lock().map_err(|e| e.to_string())?;
        let raw = fs::read_to_string(self.pending_path())
            .map_err(|_| "no pending firewall commit to confirm".to_string())?;
        let parsed = json::parse(&raw).map_err(|e| e.to_string())?;
        let expected = parsed
            .get_str("token")
            .ok_or("corrupt pending commit token")?;
        if expected != token {
            return Err("invalid confirmation token".into());
        }
        let active = parsed
            .get_str("candidate_ruleset")
            .unwrap_or_default()
            .to_string();
        atomic_write(&self.known_good_nft_path(), active.as_bytes()).map_err(|e| e.to_string())?;
        atomic_write(&self.active_nft_path(), active.as_bytes()).map_err(|e| e.to_string())?;
        fs::remove_file(self.pending_path()).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn rollback_now(&self) -> Result<(), String> {
        let _guard = self.acquire_lock().map_err(|e| e.to_string())?;
        self.rollback_unlocked()
    }

    fn rollback_unlocked(&self) -> Result<(), String> {
        let restore_src = if self.pending_path().exists() {
            let raw = fs::read_to_string(self.pending_path()).map_err(|e| e.to_string())?;
            let parsed = json::parse(&raw).map_err(|e| e.to_string())?;
            parsed
                .get_str("previous_ruleset")
                .unwrap_or_default()
                .to_string()
        } else {
            fs::read_to_string(self.known_good_nft_path()).unwrap_or_default()
        };

        if restore_src.is_empty() {
            validate_table_name(&self.table_name).map_err(|e| format!("{e:?}"))?;
            let delete_batch = format!(
                "add table inet {}\ndelete table inet {}\n",
                self.table_name, self.table_name
            );
            Self::run_nft(&delete_batch, false).map_err(|e| e.to_string())?;
            let _ = fs::remove_file(self.active_nft_path());
        } else {
            Self::run_nft(&restore_src, true).map_err(|e| e.to_string())?;
            Self::run_nft(&restore_src, false).map_err(|e| e.to_string())?;
            atomic_write(&self.active_nft_path(), restore_src.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        let _ = fs::remove_file(self.pending_path());
        Ok(())
    }

    /// Check deadline and roll back automatically if expired. Returns true if rolled back.
    pub fn rollback_if_expired(&self) -> Result<bool, String> {
        if !self.pending_path().exists() {
            return Ok(false);
        }
        let raw = fs::read_to_string(self.pending_path()).map_err(|e| e.to_string())?;
        let parsed = json::parse(&raw).map_err(|e| e.to_string())?;
        let deadline = parsed.get_u64("deadline_epoch").unwrap_or(0);
        if now_epoch() >= deadline {
            self.rollback_now()?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn restore_persisted(&self) -> Result<(), String> {
        let _guard = self.acquire_lock().map_err(|e| e.to_string())?;
        let path = if self.known_good_nft_path().exists() {
            self.known_good_nft_path()
        } else {
            self.active_nft_path()
        };
        let rules =
            fs::read_to_string(path).map_err(|_| "no persisted firewall ruleset found".to_string())?;
        Self::run_nft(&rules, true).map_err(|e| e.to_string())?;
        Self::run_nft(&rules, false).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn pending_status(&self) -> Option<Value> {
        let raw = fs::read_to_string(self.pending_path()).ok()?;
        let parsed = json::parse(&raw).ok()?;
        let deadline = parsed.get_u64("deadline_epoch")?;
        let remaining = deadline.saturating_sub(now_epoch());
        Some(obj(vec![
            ("pending", Value::Bool(true)),
            ("deadline_epoch", Value::Number(deadline as f64)),
            ("remaining_secs", Value::Number(remaining as f64)),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_lock_rejects_concurrent_acquire() {
        let dir = std::env::temp_dir().join(format!("aegis-lock-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let engine = FirewallEngine::new(&dir, "aegis_test");
        let _g1 = engine.acquire_lock().expect("first lock succeeds");
        let err = engine.acquire_lock().err().expect("second lock must fail");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop(_g1);
        let _g2 = engine.acquire_lock().expect("lock succeeds after release");
        drop(_g2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn preview_produces_diff_without_touching_kernel() {
        let dir = std::env::temp_dir().join(format!("aegis-preview-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let engine = FirewallEngine::new(&dir, "aegis_test");
        let (rendered, diff) = engine.preview(&FirewallPolicy::default()).unwrap();
        assert!(rendered.contains("table inet aegis_test"));
        assert!(diff.contains("+++ candidate"));
        let _ = fs::remove_dir_all(&dir);
    }
}
