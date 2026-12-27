//! AEGIS Proprietary Encrypted Backup Container (`.aegbackup`).
//! Format: `AEGIS-BACKUP\x00\x01` (14B magic+ver) + u32_be(header_len) + header_json + ciphertext + 32B HMAC-SHA256 tag.
//! Uses standardized Argon2id (when `argon2` CLI available, else PBKDF2-HMAC-SHA256 fallback) + AES-256-CBC + HMAC-SHA256 Encrypt-then-MAC.
#![forbid(unsafe_code)]

use crate::auth::{csprng_hex, now_epoch};
use crate::json::{self, obj, Value};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

pub const MAGIC: &[u8; 14] = b"AEGIS-BACKUP\x00\x01";

fn hex_to_bytes(h: &str) -> Result<Vec<u8>, String> {
    let s = h.trim();
    if s.len() % 2 != 0 {
        return Err("invalid hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "invalid hex".into()))
        .collect()
}

fn bytes_to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn const_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Derive 64 bytes (32B enc_key || 32B mac_key) using Argon2id (or OpenSSL PBKDF2 fallback).
fn derive_keys(password: &str, salt_hex: &str) -> Result<(String, String, &'static str), String> {
    if password.len() < 8 {
        return Err("backup password must be at least 8 characters".into());
    }
    let argon = Command::new("argon2")
        .args([salt_hex, "-id", "-t", "3", "-m", "15", "-p", "1", "-l", "64", "-r"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    if let Ok(mut ch) = argon {
        if let Some(mut stdin) = ch.stdin.take() {
            let _ = stdin.write_all(password.as_bytes());
        }
        if let Ok(out) = ch.wait_with_output() {
            if out.status.success() {
                let hex = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if hex.len() == 128 {
                    return Ok((hex[..64].to_string(), hex[64..].to_string(), "argon2id"));
                }
            }
        }
    }
    // Fallback to OpenSSL PBKDF2-HMAC-SHA256 600k iterations if argon2 binary unavailable
    let pb = Command::new("openssl")
        .args(["kdf", "-keylen", "64", "-kdfopt", "digest:SHA256", "-kdfopt", &format!("pass:{password}"), "-kdfopt", &format!("salt:{salt_hex}"), "-kdfopt", "iter:600000", "PBKDF2"])
        .output()
        .map_err(|e| format!("openssl kdf failed: {e}"))?;
    if !pb.status.success() {
        return Err("key derivation failed".into());
    }
    let hex: String = String::from_utf8_lossy(&pb.stdout).chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 128 {
        return Err("unexpected KDF output length".into());
    }
    Ok((hex[..64].to_string(), hex[64..].to_string(), "pbkdf2-sha256"))
}

fn hmac_sha256(mac_key_hex: &str, data: &[u8]) -> Result<[u8; 32], String> {
    let tmp = std::env::temp_dir().join(format!("aegis_hmac_{}.bin", csprng_hex(6)?));
    fs::write(&tmp, data).map_err(|e| e.to_string())?;
    let out = Command::new("openssl")
        .args(["dgst", "-sha256", "-mac", "HMAC", "-macopt", &format!("hexkey:{mac_key_hex}"), "-binary", &tmp.display().to_string()])
        .output();
    let _ = fs::remove_file(&tmp);
    let o = out.map_err(|e| format!("hmac failed: {e}"))?;
    if !o.status.success() || o.stdout.len() != 32 {
        return Err("hmac computation failed".into());
    }
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&o.stdout);
    Ok(tag)
}

pub fn encrypt_backup(payload_json: &[u8], password: &str, appliance_ver: &str) -> Result<Vec<u8>, String> {
    let salt_hex = csprng_hex(16)?;
    let iv_hex = csprng_hex(16)?;
    let (enc_key, mac_key, kdf_name) = derive_keys(password, &salt_hex)?;

    let tmp_in = std::env::temp_dir().join(format!("aegis_bk_in_{}.bin", csprng_hex(6)?));
    let tmp_out = std::env::temp_dir().join(format!("aegis_bk_out_{}.bin", csprng_hex(6)?));
    fs::write(&tmp_in, payload_json).map_err(|e| e.to_string())?;
    let enc = Command::new("openssl")
        .args(["enc", "-aes-256-cbc", "-e", "-K", &enc_key, "-iv", &iv_hex, "-in", &tmp_in.display().to_string(), "-out", &tmp_out.display().to_string()])
        .output();
    let _ = fs::remove_file(&tmp_in);
    let ct = match enc {
        Ok(o) if o.status.success() => {
            let b = fs::read(&tmp_out).map_err(|e| e.to_string());
            let _ = fs::remove_file(&tmp_out);
            b?
        }
        Ok(o) => {
            let _ = fs::remove_file(&tmp_out);
            return Err(format!("openssl enc failed: {}", String::from_utf8_lossy(&o.stderr).trim()));
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_out);
            return Err(format!("openssl spawn failed: {e}"));
        }
    };

    let hdr_bytes = obj(vec![
        ("format", Value::String("AEGIS-BACKUP".into())),
        ("version", Value::Number(1.0)),
        ("kdf", Value::String(kdf_name.into())),
        ("cipher", Value::String("aes-256-cbc+hmac-sha256".into())),
        ("salt_hex", Value::String(salt_hex)),
        ("iv_hex", Value::String(iv_hex)),
        ("created_at", Value::Number(now_epoch() as f64)),
        ("appliance_version", Value::String(appliance_ver.into())),
        ("excludes_active_sessions", Value::Bool(true)),
    ])
    .to_json_string()
    .into_bytes();

    let mut body = Vec::with_capacity(14 + 4 + hdr_bytes.len() + ct.len() + 32);
    body.extend_from_slice(MAGIC);
    body.extend_from_slice(&(hdr_bytes.len() as u32).to_be_bytes());
    body.extend_from_slice(&hdr_bytes);
    body.extend_from_slice(&ct);
    let tag = hmac_sha256(&mac_key, &body)?;
    body.extend_from_slice(&tag);
    Ok(body)
}

pub fn inspect_header(container: &[u8]) -> Result<Value, String> {
    if container.len() < 14 + 4 + 32 || &container[..14] != MAGIC {
        return Err("invalid AEGIS-BACKUP magic or version".into());
    }
    let hlen = u32::from_be_bytes([container[14], container[15], container[16], container[17]]) as usize;
    if hlen > 16384 || 18 + hlen + 32 > container.len() {
        return Err("corrupted or truncated backup header".into());
    }
    let htxt = std::str::from_utf8(&container[18..18 + hlen]).map_err(|_| "invalid header UTF-8")?;
    json::parse(htxt).map_err(|e| e.to_string())
}

pub fn decrypt_backup(container: &[u8], password: &str) -> Result<(Value, Value), String> {
    let hdr = inspect_header(container)?;
    let hlen = u32::from_be_bytes([container[14], container[15], container[16], container[17]]) as usize;
    let salt_hex = hdr.get_str("salt_hex").ok_or("missing salt_hex")?;
    let iv_hex = hdr.get_str("iv_hex").ok_or("missing iv_hex")?;
    let (enc_key, mac_key, _) = derive_keys(password, salt_hex)?;

    let split = container.len() - 32;
    let body = &container[..split];
    let tag = &container[split..];
    let expected = hmac_sha256(&mac_key, body)?;
    if !const_eq(tag, &expected) {
        return Err("authentication failed (wrong password or modified backup file)".into());
    }

    let ct = &body[18 + hlen..];
    let tmp_in = std::env::temp_dir().join(format!("aegis_bk_din_{}.bin", csprng_hex(6)?));
    let tmp_out = std::env::temp_dir().join(format!("aegis_bk_dout_{}.bin", csprng_hex(6)?));
    fs::write(&tmp_in, ct).map_err(|e| e.to_string())?;
    let dec = Command::new("openssl")
        .args(["enc", "-aes-256-cbc", "-d", "-K", &enc_key, "-iv", iv_hex, "-in", &tmp_in.display().to_string(), "-out", &tmp_out.display().to_string()])
        .output();
    let _ = fs::remove_file(&tmp_in);
    let plain = match dec {
        Ok(o) if o.status.success() => {
            let b = fs::read(&tmp_out).map_err(|e| e.to_string());
            let _ = fs::remove_file(&tmp_out);
            b?
        }
        _ => {
            let _ = fs::remove_file(&tmp_out);
            return Err("decryption failed".into());
        }
    };
    let txt = std::str::from_utf8(&plain).map_err(|_| "invalid decrypted payload")?;
    let payload = json::parse(txt).map_err(|e| e.to_string())?;
    Ok((hdr, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_decrypts_and_rejects_tamper_or_wrong_password() {
        let sample = br#"{"firewall_policy":{"version":1},"secret_marker":"SHOULD_NOT_BE_CLEARTEXT"}"#;
        let enc = encrypt_backup(sample, "StrongBackupPass!2026", "0.6.4-beta.6").unwrap();
        assert!(enc.starts_with(MAGIC));
        assert!(!String::from_utf8_lossy(&enc).contains("SHOULD_NOT_BE_CLEARTEXT"));

        let (_hdr, dec) = decrypt_backup(&enc, "StrongBackupPass!2026").unwrap();
        assert_eq!(dec.get_str("secret_marker"), Some("SHOULD_NOT_BE_CLEARTEXT"));
        assert!(decrypt_backup(&enc, "WrongPassword!").is_err());

        let mut tampered = enc.clone();
        let last = tampered.len() - 40;
        tampered[last] ^= 0xff;
        assert!(decrypt_backup(&tampered, "StrongBackupPass!2026").is_err());
        assert!(decrypt_backup(&enc[..20], "StrongBackupPass!2026").is_err());
    }
}
