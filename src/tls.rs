//! TLS 1.2 / 1.3 certificate management (delegated to system `openssl`, zero custom crypto)
//! and hardened nginx HTTPS reverse-proxy configuration generator.

use crate::json::{obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct TlsManager {
    cert_dir: PathBuf,
}

impl TlsManager {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            cert_dir: data_dir.as_ref().join("tls"),
        }
    }

    pub fn cert_path(&self) -> PathBuf {
        self.cert_dir.join("server.crt")
    }

    pub fn key_path(&self) -> PathBuf {
        self.cert_dir.join("server.key")
    }

    pub fn is_configured(&self) -> bool {
        self.cert_path().exists() && self.key_path().exists()
    }

    /// Generate an initial self-signed ECDSA P-256 certificate valid for 365 days using `openssl`.
    pub fn ensure_self_signed(&self, common_name: &str) -> Result<bool, String> {
        if self.is_configured() {
            return Ok(false);
        }
        self.regenerate_self_signed(common_name)
    }

    pub fn regenerate_self_signed(&self, common_name: &str) -> Result<bool, String> {
        let safe_cn: String = common_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .take(64)
            .collect();
        let cn = if safe_cn.is_empty() {
            "aegis.local"
        } else {
            &safe_cn
        };
        fs::create_dir_all(&self.cert_dir).map_err(|e| e.to_string())?;
        let key = self.key_path();
        let crt = self.cert_path();
        let san = format!("subjectAltName=DNS:{cn},DNS:localhost,IP:127.0.0.1");
        let subj = format!("/CN={cn}/O=AEGIS Firewall");
        let out = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "365",
                "-keyout",
                &key.to_string_lossy(),
                "-out",
                &crt.to_string_lossy(),
                "-subj",
                &subj,
                "-addext",
                &san,
            ])
            .output()
            .map_err(|e| format!("openssl unavailable: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "openssl cert generation failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key, fs::Permissions::from_mode(0o600));
            let _ = fs::set_permissions(&crt, fs::Permissions::from_mode(0o644));
        }
        Ok(true)
    }

    /// Validate and atomically import a custom PEM certificate and private key.
    pub fn import_custom_pem(&self, cert_pem: &str, key_pem: &str) -> Result<(), String> {
        if !cert_pem.contains("BEGIN CERTIFICATE") || !key_pem.contains("PRIVATE KEY") {
            return Err("invalid PEM certificate or private key header".into());
        }
        if cert_pem.len() > 64 * 1024 || key_pem.len() > 64 * 1024 {
            return Err("PEM input exceeds 64 KiB limit".into());
        }
        fs::create_dir_all(&self.cert_dir).map_err(|e| e.to_string())?;
        let tmp_crt = self.cert_dir.join("import.crt.tmp");
        let tmp_key = self.cert_dir.join("import.key.tmp");
        atomic_write_file(&tmp_crt, cert_pem.as_bytes(), Some(0o644)).map_err(|e| e.to_string())?;
        atomic_write_file(&tmp_key, key_pem.as_bytes(), Some(0o600)).map_err(|e| e.to_string())?;

        // Verify certificate syntax with openssl.
        let v_crt = Command::new("openssl")
            .args(["x509", "-in", &tmp_crt.to_string_lossy(), "-noout"])
            .output()
            .map_err(|e| format!("openssl unavailable: {e}"))?;
        if !v_crt.status.success() {
            let _ = fs::remove_file(&tmp_crt);
            let _ = fs::remove_file(&tmp_key);
            return Err("invalid X.509 certificate".into());
        }
        // Verify private key syntax with openssl.
        let v_key = Command::new("openssl")
            .args(["pkey", "-in", &tmp_key.to_string_lossy(), "-noout"])
            .output()
            .map_err(|e| format!("openssl unavailable: {e}"))?;
        if !v_key.status.success() {
            let _ = fs::remove_file(&tmp_crt);
            let _ = fs::remove_file(&tmp_key);
            return Err("invalid private key".into());
        }
        // Verify public key matches between certificate and private key.
        let cert_pub = Command::new("openssl")
            .args(["x509", "-in", &tmp_crt.to_string_lossy(), "-pubkey", "-noout"])
            .output()
            .map_err(|e| e.to_string())?;
        let key_pub = Command::new("openssl")
            .args(["pkey", "-in", &tmp_key.to_string_lossy(), "-pubout"])
            .output()
            .map_err(|e| e.to_string())?;
        if cert_pub.stdout != key_pub.stdout || cert_pub.stdout.is_empty() {
            let _ = fs::remove_file(&tmp_crt);
            let _ = fs::remove_file(&tmp_key);
            return Err("certificate and private key do not match".into());
        }
        fs::rename(&tmp_crt, self.cert_path()).map_err(|e| e.to_string())?;
        fs::rename(&tmp_key, self.key_path()).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Return public certificate metadata (NEVER returns the private key).
    pub fn status_json(&self) -> Value {
        if !self.is_configured() {
            return obj(vec![
                ("configured", Value::Bool(false)),
                ("subject", Value::Null),
                ("issuer", Value::Null),
                ("not_after", Value::Null),
                ("fingerprint_sha256", Value::Null),
                ("min_protocol", Value::String("TLSv1.2".into())),
                ("max_protocol", Value::String("TLSv1.3".into())),
            ]);
        }
        let crt = self.cert_path().to_string_lossy().into_owned();
        let meta = Command::new("openssl")
            .args([
                "x509",
                "-in",
                &crt,
                "-noout",
                "-subject",
                "-issuer",
                "-enddate",
                "-fingerprint",
                "-sha256",
            ])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let pick = |prefix: &str| -> Value {
            meta.lines()
                .find_map(|l| l.strip_prefix(prefix).map(|v| Value::String(v.trim().into())))
                .unwrap_or(Value::Null)
        };
        obj(vec![
            ("configured", Value::Bool(true)),
            ("subject", pick("subject=")),
            ("issuer", pick("issuer=")),
            ("not_after", pick("notAfter=")),
            ("fingerprint_sha256", pick("sha256 Fingerprint=")),
            ("min_protocol", Value::String("TLSv1.2".into())),
            ("max_protocol", Value::String("TLSv1.3".into())),
        ])
    }

    /// Render a hardened nginx HTTPS reverse-proxy config (TLS 1.2/1.3 + HTTP->HTTPS redirect).
    pub fn render_nginx_https_conf(&self, backend_addr: &str, https_port: u16, http_port: u16) -> String {
        format!(
            r#"# Managed by AEGIS Firewall — Mandatory HTTPS (TLS 1.2 / 1.3)
server {{
    listen {http_port};
    listen [::]:{http_port};
    server_name _;
    return 301 https://$host:{https_port}$request_uri;
}}

server {{
    listen {https_port} ssl;
    listen [::]:{https_port} ssl;
    server_name _;

    ssl_certificate {crt};
    ssl_certificate_key {key};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    ssl_session_timeout 1d;
    ssl_session_cache shared:AEGIS_TLS:10m;
    ssl_session_tickets off;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;

    client_max_body_size 2m;

    location = /api/v1/updates/offline {{
        client_max_body_size 64m;
        proxy_pass http://{backend_addr};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 300s;
    }}

    location / {{
        proxy_pass http://{backend_addr};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_read_timeout 60s;
    }}
}}
"#,
            crt = self.cert_path().display(),
            key = self.key_path().display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_inspects_self_signed_cert_when_openssl_available() {
        if Command::new("openssl").arg("version").output().is_err() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("aegis-tls-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mgr = TlsManager::new(&dir);
        assert!(mgr.ensure_self_signed("aegis-lab.local").unwrap());
        let st = mgr.status_json();
        assert_eq!(st.get_bool("configured"), Some(true));
        assert!(st.get_str("fingerprint_sha256").is_some());
        let nginx = mgr.render_nginx_https_conf("127.0.0.1:8080", 443, 80);
        assert!(nginx.contains("TLSv1.2 TLSv1.3"));
        assert!(nginx.contains("return 301 https://"));
        // Rejects mismatched or junk PEM
        assert!(mgr.import_custom_pem("not a cert", "not a key").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
