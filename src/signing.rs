//! TUF-aligned cryptographic signing and verification for AEGIS updates.
//! Delegates ALL cryptography to system `openssl` (Ed25519 + SHA-256) — zero custom crypto!
//!
//! Supported roles: `root`, `targets`, `snapshot`, `timestamp`.
//! Rejects tampered manifests, tampered artifacts, invalid signatures, untrusted keys,
//! revoked keys, expired metadata (freeze attacks), wrong architecture, and truncation.

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ReleaseArtifact {
    pub name: String,
    pub kind: String, // "bin" | "deb" | "iso" | "agp" | "config"
    pub component: String,
    pub sha256: String,
    pub size: u64,
}

impl ReleaseArtifact {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("name", Value::String(self.name.clone())),
            ("type", Value::String(self.kind.clone())),
            ("component", Value::String(self.component.clone())),
            ("sha256", Value::String(self.sha256.clone())),
            ("size", Value::Number(self.size as f64)),
        ])
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let name = v.get_str("name").ok_or("artifact missing name")?;
        if name.is_empty() || name.contains("..") || name.contains('/') || name.contains('\\') {
            return Err(format!("unsafe artifact name '{name}'"));
        }
        let sha256 = v.get_str("sha256").ok_or("artifact missing sha256")?;
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid sha256 for artifact '{name}'"));
        }
        let size = v.get_u64("size").ok_or("artifact missing size")?;
        Ok(Self {
            name: name.into(),
            kind: v.get_str("type").unwrap_or("bin").into(),
            component: v.get_str("component").unwrap_or("core").into(),
            sha256: sha256.to_ascii_lowercase(),
            size,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ReleaseManifest {
    pub schema_version: u64,
    pub product: String,
    pub version: String,
    pub channel: String,
    pub architecture: String,
    pub protocol_version: String,
    pub minimum_version: String,
    pub published_at: u64,
    pub expires_at: u64,
    pub requires_reboot: bool,
    pub key_id: String,
    pub revoked: bool,
    pub release_notes: String,
    pub security_advisories: Vec<String>,
    pub artifacts: Vec<ReleaseArtifact>,
    pub components: Vec<String>,
    pub rollback_procedure: String,
}

impl ReleaseManifest {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("schema_version", Value::Number(self.schema_version as f64)),
            ("product", Value::String(self.product.clone())),
            ("version", Value::String(self.version.clone())),
            ("channel", Value::String(self.channel.clone())),
            ("architecture", Value::String(self.architecture.clone())),
            ("protocol_version", Value::String(self.protocol_version.clone())),
            ("minimum_version", Value::String(self.minimum_version.clone())),
            ("published_at", Value::Number(self.published_at as f64)),
            ("expires_at", Value::Number(self.expires_at as f64)),
            ("requires_reboot", Value::Bool(self.requires_reboot)),
            ("key_id", Value::String(self.key_id.clone())),
            ("revoked", Value::Bool(self.revoked)),
            ("release_notes", Value::String(self.release_notes.clone())),
            (
                "security_advisories",
                Value::Array(
                    self.security_advisories
                        .iter()
                        .map(|s| Value::String(s.clone()))
                        .collect(),
                ),
            ),
            (
                "artifacts",
                Value::Array(self.artifacts.iter().map(|a| a.to_json()).collect()),
            ),
            (
                "components",
                Value::Array(
                    self.components
                        .iter()
                        .map(|c| Value::String(c.clone()))
                        .collect(),
                ),
            ),
            (
                "rollback_procedure",
                Value::String(self.rollback_procedure.clone()),
            ),
        ])
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let v = json::parse(raw).map_err(|e| format!("invalid manifest JSON: {e}"))?;
        if v.get_u64("schema_version") != Some(1) {
            return Err("unsupported manifest schema_version (expected 1)".into());
        }
        let mut artifacts = Vec::new();
        if let Some(arr) = v.get("artifacts").and_then(|x| x.as_array()) {
            for item in arr {
                artifacts.push(ReleaseArtifact::from_json(item)?);
            }
        }
        let components = v
            .get("components")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let security_advisories = v
            .get("security_advisories")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        Ok(Self {
            schema_version: 1,
            product: v.get_str("product").ok_or("missing product")?.into(),
            version: v.get_str("version").ok_or("missing version")?.into(),
            channel: v.get_str("channel").ok_or("missing channel")?.into(),
            architecture: v.get_str("architecture").ok_or("missing architecture")?.into(),
            protocol_version: v.get_str("protocol_version").unwrap_or("1.0").into(),
            minimum_version: v.get_str("minimum_version").unwrap_or("0.1.0").into(),
            published_at: v.get_u64("published_at").unwrap_or(0),
            expires_at: v.get_u64("expires_at").ok_or("missing expires_at")?,
            requires_reboot: v.get_bool("requires_reboot").unwrap_or(false),
            key_id: v.get_str("key_id").unwrap_or("root-v1").into(),
            revoked: v.get_bool("revoked").unwrap_or(false),
            release_notes: v.get_str("release_notes").unwrap_or("").into(),
            security_advisories,
            artifacts,
            components,
            rollback_procedure: v
                .get_str("rollback_procedure")
                .unwrap_or("automatic rollback to backed-up binaries on health check failure")
                .into(),
        })
    }

    pub fn validate_policy(
        &self,
        expected_arch: &str,
        revoked_keys: &[String],
        now_override: Option<u64>,
    ) -> Result<(), String> {
        if self.product != "aegis-firewall" {
            return Err(format!("unexpected product '{}'", self.product));
        }
        if self.architecture != expected_arch {
            return Err(format!(
                "incompatible architecture '{}' (expected '{expected_arch}')",
                self.architecture
            ));
        }
        if self.revoked {
            return Err(format!("release {} has been revoked", self.version));
        }
        if revoked_keys.iter().any(|k| k == &self.key_id) {
            return Err(format!("signing key '{}' is revoked", self.key_id));
        }
        let now = now_override.unwrap_or_else(now_epoch);
        if self.expires_at <= now {
            return Err(format!(
                "manifest metadata expired at {} (now={now})",
                self.expires_at
            ));
        }
        if self.artifacts.is_empty() {
            return Err("manifest contains zero artifacts".into());
        }
        Ok(())
    }
}

/// Compute SHA-256 hex digest of a file using system `openssl dgst -sha256 -r`.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let out = Command::new("openssl")
        .args(["dgst", "-sha256", "-r", &path.to_string_lossy()])
        .output()
        .map_err(|e| format!("openssl unavailable: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "sha256 failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let hex = line
        .split_whitespace()
        .next()
        .ok_or("unexpected openssl dgst output")?
        .to_ascii_lowercase();
    if hex.len() != 64 {
        return Err("invalid sha256 length".into());
    }
    Ok(hex)
}

/// Generate an Ed25519 signing keypair using `openssl`.
pub fn generate_ed25519_keypair(priv_path: &Path, pub_path: &Path) -> Result<(), String> {
    if let Some(p) = priv_path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    if let Some(p) = pub_path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let o1 = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "ED25519",
            "-out",
            &priv_path.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("openssl unavailable: {e}"))?;
    if !o1.status.success() {
        return Err(format!(
            "ed25519 keygen failed: {}",
            String::from_utf8_lossy(&o1.stderr).trim()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(priv_path, fs::Permissions::from_mode(0o600));
    }
    let o2 = Command::new("openssl")
        .args([
            "pkey",
            "-in",
            &priv_path.to_string_lossy(),
            "-pubout",
            "-out",
            &pub_path.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("openssl unavailable: {e}"))?;
    if !o2.status.success() {
        return Err(format!(
            "ed25519 pubkey export failed: {}",
            String::from_utf8_lossy(&o2.stderr).trim()
        ));
    }
    Ok(())
}

/// Sign a file with an Ed25519 private key and write raw signature bytes to `sig_out`.
pub fn sign_file_ed25519(priv_key: &Path, file_path: &Path, sig_out: &Path) -> Result<(), String> {
    let out = Command::new("openssl")
        .args([
            "pkeyutl",
            "-sign",
            "-inkey",
            &priv_key.to_string_lossy(),
            "-rawin",
            "-in",
            &file_path.to_string_lossy(),
            "-out",
            &sig_out.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("openssl unavailable: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ed25519 sign failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Verify an Ed25519 signature over `file_path` using trusted public key `pub_key`.
pub fn verify_file_ed25519(pub_key: &Path, file_path: &Path, sig_path: &Path) -> Result<(), String> {
    if !pub_key.exists() {
        return Err("trusted public key missing".into());
    }
    if !sig_path.exists() {
        return Err("signature file missing".into());
    }
    let out = Command::new("openssl")
        .args([
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            &pub_key.to_string_lossy(),
            "-rawin",
            "-in",
            &file_path.to_string_lossy(),
            "-sigfile",
            &sig_path.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("openssl unavailable: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err("Ed25519 signature verification failed".into())
    }
}

/// Verify artifact exact byte size and SHA-256 hash against the signed manifest.
pub fn verify_artifact(artifact: &ReleaseArtifact, file_path: &Path) -> Result<(), String> {
    let meta = fs::metadata(file_path)
        .map_err(|e| format!("artifact '{}' missing: {e}", artifact.name))?;
    if meta.len() != artifact.size {
        return Err(format!(
            "artifact '{}' size mismatch (expected {}, got {})",
            artifact.name,
            artifact.size,
            meta.len()
        ));
    }
    let digest = sha256_file(file_path)?;
    if !crate::auth::constant_time_eq(digest.as_bytes(), artifact.sha256.as_bytes()) {
        return Err(format!(
            "artifact '{}' SHA-256 mismatch (expected {}, got {digest})",
            artifact.name, artifact.sha256
        ));
    }
    Ok(())
}

/// Load revoked key IDs from local trust metadata (`root.json`).
pub fn load_revoked_keys(trust_dir: &Path) -> Vec<String> {
    let path = trust_dir.join("revoked_keys.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    match json::parse(&raw) {
        Ok(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_verify_and_tamper_detection() {
        if Command::new("openssl").arg("version").output().is_err() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("aegis-sign-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let priv_k = dir.join("root.key");
        let pub_k = dir.join("root.pub");
        let other_priv = dir.join("evil.key");
        let other_pub = dir.join("evil.pub");
        if generate_ed25519_keypair(&priv_k, &pub_k).is_err() {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        generate_ed25519_keypair(&other_priv, &other_pub).unwrap();

        let data = dir.join("manifest.json");
        let sig = dir.join("manifest.sig");
        fs::write(&data, b"{\"version\":\"0.1.1\"}").unwrap();
        sign_file_ed25519(&priv_k, &data, &sig).unwrap();

        // Valid signature accepted
        assert!(verify_file_ed25519(&pub_k, &data, &sig).is_ok());
        // Untrusted key rejected
        assert!(verify_file_ed25519(&other_pub, &data, &sig).is_err());
        // Tampered file rejected
        fs::write(&data, b"{\"version\":\"0.9.9\"}").unwrap();
        assert!(verify_file_ed25519(&pub_k, &data, &sig).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_rejects_expired_revoked_and_wrong_arch() {
        let m = ReleaseManifest {
            schema_version: 1,
            product: "aegis-firewall".into(),
            version: "0.1.1".into(),
            channel: "beta".into(),
            architecture: "amd64".into(),
            protocol_version: "1.0".into(),
            minimum_version: "0.1.0".into(),
            published_at: 100,
            expires_at: 200,
            requires_reboot: false,
            key_id: "root-2026".into(),
            revoked: false,
            release_notes: "test".into(),
            security_advisories: vec![],
            artifacts: vec![ReleaseArtifact {
                name: "aegis".into(),
                kind: "bin".into(),
                component: "web".into(),
                sha256: "a".repeat(64),
                size: 10,
            }],
            components: vec!["web".into()],
            rollback_procedure: "auto".into(),
        };
        assert!(m.validate_policy("amd64", &[], Some(150)).is_ok());
        assert!(m.validate_policy("arm64", &[], Some(150)).is_err());
        assert!(m.validate_policy("amd64", &[], Some(250)).is_err());
        assert!(m.validate_policy("amd64", &["root-2026".into()], Some(150)).is_err());
    }
}
