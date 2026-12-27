//! Append-only structured JSONL audit log with automatic secret redaction and retention.

use crate::json::{self, obj, Value};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_ENTRIES: usize = 5000;

pub struct AuditLog {
    path: PathBuf,
    max_entries: usize,
    guard: Mutex<()>,
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn redact_sensitive(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    for marker in [
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "token",
        "authorization",
        "bearer ",
        "private_key",
    ] {
        if lower.contains(marker) {
            return "[REDACTED]".into();
        }
    }
    input.to_string()
}

impl AuditLog {
    pub fn new(path: impl Into<PathBuf>, max_entries: usize) -> Self {
        Self {
            path: path.into(),
            max_entries: max_entries.max(50),
            guard: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        correlation_id: &str,
        actor: &str,
        role: &str,
        action: &str,
        resource: &str,
        result: &str,
        detail: &str,
    ) {
        let Ok(_lock) = self.guard.lock() else {
            return;
        };
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let safe_detail = redact_sensitive(detail);
        let entry = obj(vec![
            ("timestamp", Value::Number(now_epoch() as f64)),
            ("correlation_id", Value::String(correlation_id.into())),
            ("actor", Value::String(actor.into())),
            ("role", Value::String(role.into())),
            ("action", Value::String(action.into())),
            ("resource", Value::String(resource.into())),
            ("result", Value::String(result.into())),
            ("detail", Value::String(safe_detail)),
        ]);
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(f, "{}", entry.to_json_string());
        }
        self.prune_locked();
    }

    fn prune_locked(&self) {
        let Ok(file) = fs::File::open(&self.path) else {
            return;
        };
        let lines: Vec<String> = BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .collect();
        if lines.len() <= self.max_entries {
            return;
        }
        let keep = &lines[lines.len() - self.max_entries..];
        let tmp = self.path.with_extension("tmp");
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
        {
            for l in keep {
                let _ = writeln!(f, "{l}");
            }
            let _ = f.sync_all();
            let _ = fs::rename(&tmp, &self.path);
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<Value> {
        let Ok(_lock) = self.guard.lock() else {
            return Vec::new();
        };
        let Ok(file) = fs::File::open(&self.path) else {
            return Vec::new();
        };
        let lines: Vec<String> = BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .collect();
        let take = limit.clamp(1, 500);
        lines
            .iter()
            .rev()
            .take(take)
            .filter_map(|l| json::parse(l).ok())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_and_retains_entries() {
        let path = std::env::temp_dir().join(format!("aegis-audit-test-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&path);
        let log = AuditLog::new(&path, 50);
        log.record("cid-1", "admin", "Administrator", "login", "auth", "ok", "signed in");
        log.record(
            "cid-2",
            "admin",
            "Administrator",
            "update_ai",
            "ai",
            "ok",
            "api_key=sk-should-not-appear",
        );
        let entries = log.recent(10);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].get_str("detail"), Some("[REDACTED]"));
        assert_eq!(entries[1].get_str("detail"), Some("signed in"));
        let _ = fs::remove_file(&path);
    }
}
