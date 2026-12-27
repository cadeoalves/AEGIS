//! Versioned atomic configuration persistence, migrations, snapshots, and
//! backup/restore with secrets separated into a restricted file (`0600`).

use crate::json::{self, obj, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const CURRENT_SCHEMA_VERSION: u64 = 1;

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn atomic_write_file(path: &Path, data: &[u8], mode: Option<u32>) -> io::Result<()> {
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
        if let Some(m) = mode {
            let _ = f.set_permissions(fs::Permissions::from_mode(m));
        }
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub struct ConfigStore {
    data_dir: PathBuf,
}

impl ConfigStore {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }

    pub fn config_path(&self) -> PathBuf {
        self.data_dir.join("config.json")
    }

    pub fn secrets_path(&self) -> PathBuf {
        self.data_dir.join("secrets.json")
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.data_dir.join("snapshots")
    }

    pub fn load_config(&self) -> Result<Value, String> {
        let path = self.config_path();
        if !path.exists() {
            return Ok(default_config());
        }
        let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let val = json::parse(&raw).map_err(|e| e.to_string())?;
        Ok(migrate_config(val))
    }

    pub fn save_config(&self, cfg: &Value) -> Result<(), String> {
        atomic_write_file(&self.config_path(), cfg.to_json_string().as_bytes(), Some(0o640))
            .map_err(|e| e.to_string())
    }

    pub fn load_secrets(&self) -> Result<Value, String> {
        let path = self.secrets_path();
        if !path.exists() {
            return Ok(obj(vec![]));
        }
        let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        json::parse(&raw).map_err(|e| e.to_string())
    }

    pub fn save_secrets(&self, secrets: &Value) -> Result<(), String> {
        atomic_write_file(
            &self.secrets_path(),
            secrets.to_json_string().as_bytes(),
            Some(0o600),
        )
        .map_err(|e| e.to_string())
    }

    pub fn get_secret(&self, key: &str) -> Result<Option<String>, String> {
        let s = self.load_secrets()?;
        Ok(s.get_str(key).map(str::to_string))
    }

    pub fn set_secret(&self, key: &str, value: &str) -> Result<(), String> {
        let mut m = self.load_secrets()?.as_object().cloned().unwrap_or_default();
        m.insert(key.into(), Value::String(value.into()));
        self.save_secrets(&Value::Object(m))
    }

    pub fn remove_secret(&self, key: &str) -> Result<(), String> {
        let mut m = self.load_secrets()?.as_object().cloned().unwrap_or_default();
        m.remove(key);
        self.save_secrets(&Value::Object(m))
    }

    pub fn create_snapshot(&self, label: &str) -> Result<String, String> {
        let safe_label: String = label
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(32)
            .collect();
        let name = format!(
            "{}-{}.json",
            now_epoch(),
            if safe_label.is_empty() {
                "snap"
            } else {
                &safe_label
            }
        );
        let cfg = self.load_config()?;
        let dst = self.snapshots_dir().join(&name);
        atomic_write_file(&dst, cfg.to_json_string().as_bytes(), Some(0o600))
            .map_err(|e| e.to_string())?;
        Ok(name)
    }

    pub fn list_snapshots(&self) -> Vec<String> {
        let Ok(entries) = fs::read_dir(self.snapshots_dir()) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.ends_with(".json") {
                    Some(n)
                } else {
                    None
                }
            })
            .collect();
        names.sort();
        names.reverse();
        names
    }

    /// Export non-secret configuration bundle for backup (never leaks secret values).
    pub fn export_backup(&self) -> Result<Value, String> {
        let cfg = self.load_config()?;
        Ok(obj(vec![
            ("format", Value::String("aegis-backup-v1".into())),
            ("exported_at", Value::Number(now_epoch() as f64)),
            ("schema_version", Value::Number(CURRENT_SCHEMA_VERSION as f64)),
            ("secrets_included", Value::Bool(false)),
            ("config", cfg),
        ]))
    }

    pub fn restore_backup(&self, bundle: &Value) -> Result<String, String> {
        if bundle.get_str("format") != Some("aegis-backup-v1") {
            return Err("invalid backup format (expected aegis-backup-v1)".into());
        }
        let cfg = bundle
            .get("config")
            .ok_or("backup missing config object")?;
        if cfg.as_object().is_none() {
            return Err("backup config must be an object".into());
        }
        let snap = self.create_snapshot("pre-restore")?;
        let migrated = migrate_config(cfg.clone());
        self.save_config(&migrated)?;
        Ok(snap)
    }
}

pub fn default_config() -> Value {
    obj(vec![
        ("schema_version", Value::Number(CURRENT_SCHEMA_VERSION as f64)),
        ("revision", Value::Number(1.0)),
        ("hostname", Value::String("aegis-gw".into())),
    ])
}

fn migrate_config(val: Value) -> Value {
    let ver = val.get_u64("schema_version").unwrap_or(0);
    if ver == CURRENT_SCHEMA_VERSION {
        return val;
    }
    let mut map = val.as_object().cloned().unwrap_or_default();
    map.insert(
        "schema_version".into(),
        Value::Number(CURRENT_SCHEMA_VERSION as f64),
    );
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_restore_excludes_secrets_and_creates_snapshot() {
        let dir = std::env::temp_dir().join(format!("aegis-store-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ConfigStore::new(&dir);
        store
            .save_config(&obj(vec![
                ("schema_version", Value::Number(1.0)),
                ("hostname", Value::String("fw-01".into())),
            ]))
            .unwrap();
        store
            .save_secrets(&obj(vec![("openai_key", Value::String("sk-secret".into()))]))
            .unwrap();
        let backup = store.export_backup().unwrap();
        assert_eq!(backup.get_bool("secrets_included"), Some(false));
        assert!(!backup.to_json_string().contains("sk-secret"));
        let snap = store.restore_backup(&backup).unwrap();
        assert!(store.list_snapshots().contains(&snap));
        let _ = fs::remove_dir_all(&dir);
    }
}
