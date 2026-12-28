//! `aegis-updater` — AEGIS Protocol (AGP v1.0) Update Agent CLI & signing helper.
//!
//! Commands:
//!   check | status | download | verify | install | install-offline <file.agp>
//!   history | rollback | channel list | channel set <ch> | server status | protocol info
//!   keygen <priv_out> <pub_out> | sign <priv_key> <file> <sig_out> | sha256 <file>
#![forbid(unsafe_code)]

use aegis::{
    agp::{
        is_valid_channel, sanitize_update_check_payload, AgpEnvelope, AgpMessageType, AGP_PROTOCOL,
        AGP_VERSION, CHANNELS, DEFAULT_CAPABILITIES, RESERVED_EXTENSIONS,
    },
    auth::csprng_hex,
    json::{self, obj, Value},
    signing::{generate_ed25519_keypair, sha256_file, sign_file_ed25519, ReleaseManifest},
    updater::{UpdateConfig, UpdateState, Updater},
};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
};

fn curl_call(
    url: &str,
    post_json: Option<&str>,
    out_file: Option<&Path>,
    verify_tls: bool,
) -> Result<String, String> {
    let mut cfg = format!(
        "url = \"{}\"\nsilent\nshow-error\nfail-with-body\nlocation\nconnect-timeout = 15\nspeed-limit = 1024\nspeed-time = 20\nmax-time = 300\n",
        url.replace('"', "")
    );
    if !verify_tls {
        cfg.push_str("insecure\n");
    }
    let mut args = vec!["-K".to_string(), "-".to_string()];
    let mut body_tmp = None;
    if let Some(b) = post_json {
        cfg.push_str("request = \"POST\"\nheader = \"Content-Type: application/json\"\n");
        let p = env::temp_dir().join(format!("aegis-agp-req-{}.json", process::id()));
        fs::write(&p, b.as_bytes()).map_err(|e| e.to_string())?;
        args.push("--data-binary".into());
        args.push(format!("@{}", p.display()));
        body_tmp = Some(p);
    }
    if let Some(out) = out_file {
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        args.push("-o".into());
        args.push(out.to_string_lossy().into_owned());
    }
    let mut child = Command::new("curl")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl unavailable: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if let Some(p) = body_tmp {
        let _ = fs::remove_file(p);
    }
    if !out.status.success() {
        return Err(format!(
            "AGP request failed ({url}): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn curl_download_with_progress(
    u: &Updater,
    tx_id: &str,
    url: &str,
    out_file: &Path,
    total_bytes: u64,
    target_ver: &str,
    verify_tls: bool,
) -> Result<(), String> {
    if let Some(parent) = out_file.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    u.clear_cancel();
    let part_file = PathBuf::from(format!("{}.part", out_file.display()));
    let meta_file = PathBuf::from(format!("{}.part.meta", out_file.display()));
    let expected_meta = format!("{target_ver}|{url}|{total_bytes}");
    let meta_matches = fs::read_to_string(&meta_file).map(|s| s.trim() == expected_meta).unwrap_or(false);
    if !meta_matches {
        let _ = fs::remove_file(&part_file);
        let _ = fs::write(&meta_file, &expected_meta);
    }

    let max_attempts = 3usize;
    let mut last_err = String::new();
    for attempt in 1..=max_attempts {
        if u.is_cancel_requested() {
            u.clear_cancel();
            u.record_progress(2, "CANCELLED", target_ver, 0, total_bytes, false, "Download cancelled by administrator before installation");
            return Err("cancelled by administrator".into());
        }
        let mut cfg = format!(
            "url = \"{}\"\nsilent\nshow-error\nfail-with-body\nlocation\nconnect-timeout = 15\nspeed-limit = 1024\nspeed-time = 20\nmax-time = 600\n",
            url.replace('"', "")
        );
        if !verify_tls {
            cfg.push_str("insecure\n");
        }
        let mut args = vec!["-K".to_string(), "-".to_string()];
        let existing_part = fs::metadata(&part_file).map(|m| m.len()).unwrap_or(0);
        if existing_part > 0 && (total_bytes == 0 || existing_part < total_bytes) {
            args.push("-C".into());
            args.push("-".into());
            u.append_tx_log(
                tx_id,
                "INFO",
                "DOWNLOADING",
                &format!("Attempt {attempt}/{max_attempts}: resuming {} from byte {existing_part}", out_file.file_name().unwrap_or_default().to_string_lossy()),
            );
        } else {
            let _ = fs::remove_file(&part_file);
            u.append_tx_log(
                tx_id,
                "INFO",
                "DOWNLOADING",
                &format!("Attempt {attempt}/{max_attempts}: downloading {}", out_file.file_name().unwrap_or_default().to_string_lossy()),
            );
        }
        args.push("-o".into());
        args.push(part_file.to_string_lossy().into_owned());

        let mut child = Command::new("curl")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("curl unavailable: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cfg.as_bytes());
        }
        let mut last_bytes = existing_part;
        let mut last_progress = std::time::Instant::now();
        loop {
            if u.is_cancel_requested() {
                let _ = child.kill();
                let _ = child.wait();
                u.clear_cancel();
                u.record_progress(2, "CANCELLED", target_ver, last_bytes, total_bytes, false, "Download cancelled by administrator before installation");
                return Err("cancelled by administrator".into());
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    let mut err_buf = String::new();
                    if let Some(mut se) = child.stderr.take() {
                        use std::io::Read;
                        let _ = se.read_to_string(&mut err_buf);
                    }
                    let dl_bytes = fs::metadata(&part_file).map(|m| m.len()).unwrap_or(0);
                    if status.success() && dl_bytes > 0 {
                        let _ = fs::rename(&part_file, out_file);
                        let _ = fs::remove_file(&meta_file);
                        u.record_progress(2, "DOWNLOADING", target_ver, dl_bytes, total_bytes, true, &format!("Downloaded {dl_bytes} bytes"));
                        return Ok(());
                    }
                    if err_buf.contains("416") || err_buf.contains("range") {
                        let _ = fs::remove_file(&part_file);
                    }
                    last_err = format!("AGP download failed ({url}): {}", err_buf.trim());
                    u.append_tx_log(tx_id, "WARNING", "DOWNLOADING", &last_err);
                    break;
                }
                Ok(None) => {
                    let dl_bytes = fs::metadata(&part_file).map(|m| m.len()).unwrap_or(0);
                    if dl_bytes > last_bytes {
                        last_bytes = dl_bytes;
                        last_progress = std::time::Instant::now();
                    } else if last_progress.elapsed().as_secs() >= 25 {
                        let _ = child.kill();
                        let _ = child.wait();
                        last_err = format!("Download stalled at {dl_bytes} bytes for 25s ({url})");
                        u.append_tx_log(tx_id, "WARNING", "DOWNLOADING", &last_err);
                        break;
                    }
                    u.record_progress(2, "DOWNLOADING", target_ver, dl_bytes, total_bytes, true, &format!("Downloading... {dl_bytes}/{total_bytes} bytes"));
                    std::thread::sleep(std::time::Duration::from_millis(750));
                }
                Err(e) => {
                    last_err = format!("curl wait error: {e}");
                    break;
                }
            }
        }
        if attempt < max_attempts {
            std::thread::sleep(std::time::Duration::from_secs(attempt as u64 * 2));
        }
    }
    u.record_progress(2, "FAILED", target_ver, fs::metadata(&part_file).map(|m| m.len()).unwrap_or(0), total_bytes, false, &last_err);
    Err(last_err)
}

fn agp_check(u: &Updater) -> Result<Value, String> {
    let cfg = UpdateConfig::load(&u.config_path);
    let cur = u.installed_version();
    let now = aegis::auth::now_epoch();
    u.update_check_meta(|m| {
        m.insert("last_attempted_check".into(), Value::Number(now as f64));
    });
    u.record_state(UpdateState::Checking, &cur, &format!("querying {}", cfg.server_url));
    let req_id = csprng_hex(8).unwrap_or_else(|_| "agp-req".into());
    let env = AgpEnvelope::new(
        AgpMessageType::UpdateCheck,
        req_id,
        sanitize_update_check_payload("aegis-firewall", &cur, &u.arch, &cfg.channel),
    );
    let base_owned = if cfg.provider == "github" {
        format!("https://raw.githubusercontent.com/{}/main", cfg.github_repo.trim_matches('/'))
    } else {
        cfg.server_url.trim_end_matches('/').to_string()
    };
    let base = base_owned.as_str();
    let payload = if cfg.provider == "github" {
        let ch_url = format!("{base}/channels/{}/{}.json", cfg.channel, u.arch);
        let raw = match curl_call(&ch_url, None, None, cfg.verify_tls) {
            Ok(r) => r,
            Err(e) => {
                u.update_check_meta(|m| { m.insert("repository_error".into(), Value::String(e.clone())); });
                u.record_state(UpdateState::Failed, &cur, &format!("github repository unavailable: {e}"));
                return Err(e);
            }
        };
        let ch_json = aegis::json::parse(&raw).map_err(|e| e.to_string())?;
        let lv = ch_json.get_str("latest_version").or_else(|| ch_json.get_str("version")).unwrap_or(&cur).to_string();
        let update_avail = match (aegis::agp::SemVer::parse(&cur), aegis::agp::SemVer::parse(&lv)) {
            (Some(c), Some(l)) => l > c,
            _ => lv != cur,
        };
        obj(vec![
            ("update_available", Value::Bool(update_avail)),
            ("current_version", Value::String(cur.clone())),
            ("latest_version", Value::String(lv)),
            ("channel", Value::String(cfg.channel.clone())),
            ("architecture", Value::String(u.arch.clone())),
            ("channel_info", ch_json),
        ])
    } else {
        let url = format!("{base}/agp/v1/");
        let raw = match curl_call(&url, Some(&env.to_json().to_json_string()), None, cfg.verify_tls) {
            Ok(r) => r,
            Err(e) => {
                u.update_check_meta(|m| {
                    m.insert("repository_error".into(), Value::String(e.clone()));
                });
                u.record_state(UpdateState::Failed, &cur, &format!("repository unavailable: {e}"));
                return Err(e);
            }
        };
        let resp = match AgpEnvelope::parse_and_validate(&raw) {
            Ok(r) => r,
            Err(e) => {
                let es = e.to_string();
                u.update_check_meta(|m| {
                    m.insert("repository_error".into(), Value::String(es.clone()));
                });
                u.record_state(UpdateState::Failed, &cur, &es);
                return Err(es);
            }
        };
        if resp.message_type == AgpMessageType::Error {
            let es = format!("server error: {}", resp.payload.to_json_string());
            u.update_check_meta(|m| {
                m.insert("repository_error".into(), Value::String(es.clone()));
            });
            u.record_state(UpdateState::Failed, &cur, &es);
            return Err(es);
        }
        resp.payload
    };

    // Checking the selected channel must not depend on other channels responding.
    let avail_ch = vec![Value::String(cfg.channel.clone())];
    let avail = payload.get_bool("update_available").unwrap_or(false);
    if avail {
        let lv = payload.get_str("latest_version").unwrap_or("unknown").to_string();
        if aegis::agp::SemVer::parse(&lv).is_none() || !lv.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+')) {
            return Err("invalid release version".into());
        }
        let tmp_m = u.state_dir.join("target_manifest.json");
        let tmp_s = u.state_dir.join("target_manifest.sig");
        let _ = fs::remove_file(&tmp_m);
        let _ = fs::remove_file(&tmp_s);
        if let Err(e) = curl_call(&format!("{base}/releases/{lv}/manifest.json"), None, Some(&tmp_m), cfg.verify_tls) {
            u.update_check_meta(|m| { m.insert("repository_error".into(), Value::String(e.clone())); });
            return Err(e);
        }
        if let Err(e) = curl_call(&format!("{base}/releases/{lv}/manifest.sig"), None, Some(&tmp_s), cfg.verify_tls) {
            u.update_check_meta(|m| { m.insert("repository_error".into(), Value::String(e.clone())); });
            return Err(e);
        }
        if cfg.require_signed_manifest {
            if let Err(e) = aegis::signing::verify_file_ed25519(&u.trust_dir.join("root.pub"), &tmp_m, &tmp_s) {
                u.update_check_meta(|m| {
                    m.insert("signature_error".into(), Value::String(e.clone()));
                    m.remove("repository_error");
                });
                u.record_state(UpdateState::Failed, &cur, &format!("manifest signature verification failed: {e}"));
                return Err(e);
            }
        }
        let manifest = ReleaseManifest::from_json_str(&fs::read_to_string(&tmp_m).map_err(|e| e.to_string())?)?;
        if manifest.version != lv { return Err("manifest version does not match selected release".into()); }
        manifest.validate_policy(&u.arch, &aegis::signing::load_revoked_keys(&u.trust_dir), None)?;
        aegis::agp::check_online_release_channel(&cfg.channel, &manifest.channel, &manifest.version)?;
        let total_bytes: u64 = manifest.artifacts.iter().map(|a| a.size).sum();
        u.update_check_meta(|m| {
            m.insert("last_successful_check".into(), Value::Number(now as f64));
            m.insert("latest_verified_version".into(), Value::String(lv.clone()));
            m.insert("target_channel".into(), Value::String(manifest.channel.clone()));
            m.insert("target_release_date".into(), Value::Number(manifest.published_at as f64));
            m.insert("target_minimum_version".into(), Value::String(manifest.minimum_version.clone()));
            m.insert("target_requires_reboot".into(), Value::Bool(manifest.requires_reboot));
            m.insert("target_size_bytes".into(), Value::Number(total_bytes as f64));
            m.insert("target_security_advisories".into(), Value::Array(manifest.security_advisories.iter().map(|x| Value::String(x.clone())).collect()));
            if !avail_ch.is_empty() {
                m.insert("available_channels".into(), Value::Array(avail_ch));
            }
            m.remove("repository_error");
            m.remove("signature_error");
        });
        u.record_state(UpdateState::Available, &lv, "update available via AGP");
    } else {
        u.update_check_meta(|m| {
            m.insert("last_successful_check".into(), Value::Number(now as f64));
            m.insert("latest_verified_version".into(), Value::String(cur.clone()));
            if !avail_ch.is_empty() {
                m.insert("available_channels".into(), Value::Array(avail_ch));
            }
            m.remove("repository_error");
            m.remove("signature_error");
        });
        u.record_state(UpdateState::Idle, &cur, "system is up to date");
    }
    Ok(payload)
}

fn agp_download(u: &Updater) -> Result<PathBuf, String> {
    let cfg = UpdateConfig::load(&u.config_path);
    let check = agp_check(u)?;
    if !check.get_bool("update_available").unwrap_or(false) {
        return Err("no update available to download".into());
    }
    let latest = check.get_str("latest_version").ok_or("missing latest_version")?;
    let tx_id = u.start_transaction(latest, 0);
    let base = if cfg.provider == "github" {
        format!("https://raw.githubusercontent.com/{}/main", cfg.github_repo.trim_matches('/'))
    } else {
        cfg.server_url.trim_end_matches('/').to_string()
    };
    let staged = u.state_dir.join("staged").join(latest);
    let agp_part = staged.join(format!("AEGIS-{latest}-{}.agp.part", u.arch));
    if !agp_part.exists() {
        let _ = fs::remove_dir_all(&staged);
    }
    if let Err(e) = fs::create_dir_all(staged.join("artifacts")) {
        u.finish_transaction(&tx_id, false, UpdateState::Failed, &e.to_string());
        return Err(e.to_string());
    }
    u.record_state(UpdateState::Downloading, latest, "downloading manifest and signature");
    u.append_tx_log(&tx_id, "INFO", "DOWNLOADING", "Downloading manifest.json and manifest.sig");

    let m_path = staged.join("manifest.json");
    let s_path = staged.join("manifest.sig");
    if let Err(e) = curl_call(&format!("{base}/releases/{latest}/manifest.json"), None, Some(&m_path), cfg.verify_tls)
        .and_then(|_| curl_call(&format!("{base}/releases/{latest}/manifest.sig"), None, Some(&s_path), cfg.verify_tls))
    {
        u.finish_transaction(&tx_id, false, UpdateState::Failed, &e);
        return Err(e);
    }

    let manifest = match fs::read_to_string(&m_path)
        .map_err(|e| e.to_string())
        .and_then(|s| ReleaseManifest::from_json_str(&s))
    {
        Ok(m) => m,
        Err(e) => {
            u.finish_transaction(&tx_id, false, UpdateState::Failed, &e);
            return Err(e);
        }
    };
    let validated = (|| {
        if cfg.require_signed_manifest {
            aegis::signing::verify_file_ed25519(&u.trust_dir.join("root.pub"), &m_path, &s_path)?;
        }
        if manifest.version != latest { return Err("manifest version changed during download".into()); }
        manifest.validate_policy(&u.arch, &aegis::signing::load_revoked_keys(&u.trust_dir), None)?;
        aegis::agp::check_online_release_channel(&cfg.channel, &manifest.channel, &manifest.version)?;
        Ok::<(), String>(())
    })();
    if let Err(e) = validated {
        u.finish_transaction(&tx_id, false, UpdateState::Failed, &e);
        return Err(e);
    }
    let total_bytes: u64 = manifest.artifacts.iter().map(|a| a.size).sum();
    if cfg.provider == "github" {
        let gh_rel = format!("https://github.com/{}/releases/download/v{latest}", cfg.github_repo.trim_matches('/'));
        let agp_file = staged.join(format!("AEGIS-{latest}-{}.agp", u.arch));
        let agp_sig = staged.join(format!("AEGIS-{latest}-{}.agp.sig", u.arch));
        u.record_progress(2, "DOWNLOADING", latest, 0, total_bytes, true, &format!("Downloading AEGIS-{latest}-{}.agp from GitHub Releases", u.arch));
        if let Err(e) = curl_download_with_progress(u, &tx_id, &format!("{gh_rel}/AEGIS-{latest}-{}.agp", u.arch), &agp_file, total_bytes, latest, cfg.verify_tls)
            .and_then(|_| curl_call(&format!("{gh_rel}/AEGIS-{latest}-{}.agp.sig", u.arch), None, Some(&agp_sig), cfg.verify_tls).map(|_| ()))
        {
            u.finish_transaction(&tx_id, false, UpdateState::Failed, &e);
            return Err(e);
        }
        u.append_tx_log(&tx_id, "INFO", "VERIFYING", "Verifying Ed25519 package signature");
        if cfg.require_signed_artifacts {
            if let Err(e) = aegis::signing::verify_file_ed25519(&u.trust_dir.join("root.pub"), &agp_file, &agp_sig) {
                u.finish_transaction(&tx_id, false, UpdateState::Failed, &e);
                return Err(e);
            }
        }
        u.append_tx_log(&tx_id, "SUCCESS", "VERIFYING", "Ed25519 signature verified; unpacking bundle");
        let unpack_dir = staged.join("bundle");
        if let Err(e) = u.unpack_agp_bundle(&agp_file, &unpack_dir) {
            u.finish_transaction(&tx_id, false, UpdateState::Failed, &e);
            return Err(e);
        }
        for art in &manifest.artifacts {
            let art_in_bundle = unpack_dir.join("artifacts").join(&art.name);
            let bin_in_bundle = unpack_dir.join("usr/local/bin").join(&art.name);
            let src_bin = if art_in_bundle.exists() { art_in_bundle } else { bin_in_bundle };
            let dst_bin = staged.join("artifacts").join(&art.name);
            if let Err(e) = fs::copy(&src_bin, &dst_bin) {
                let msg = format!("missing {} in agp bundle: {e}", art.name);
                u.finish_transaction(&tx_id, false, UpdateState::Failed, &msg);
                return Err(msg);
            }
        }
        let _ = fs::remove_dir_all(&unpack_dir);
        u.record_progress(2, "DOWNLOADING", latest, total_bytes, total_bytes, true, "Downloaded and verified GitHub .agp release");
    } else {
        let mut dl_bytes: u64 = 0;
        u.record_progress(2, "DOWNLOADING", latest, 0, total_bytes, true, &format!("Downloading {} artifacts ({total_bytes} bytes)", manifest.artifacts.len()));
        for art in &manifest.artifacts {
            let a_url = format!("{base}/releases/{latest}/artifacts/{}", art.name);
            let a_dst = staged.join("artifacts").join(&art.name);
            if let Err(e) = curl_download_with_progress(u, &tx_id, &a_url, &a_dst, total_bytes, latest, cfg.verify_tls) {
                u.finish_transaction(&tx_id, false, UpdateState::Failed, &e);
                return Err(e);
            }
            dl_bytes = dl_bytes.saturating_add(fs::metadata(&a_dst).map(|m| m.len()).unwrap_or(art.size));
            u.record_progress(2, "DOWNLOADING", latest, dl_bytes, total_bytes, true, &format!("Downloaded {} ({dl_bytes}/{total_bytes} bytes)", art.name));
        }
    }
    u.record_state(UpdateState::Staging, latest, "artifacts staged; verifying");
    if let Err(e) = u.verify_staged_dir(&staged).and_then(|_| {
        fs::write(u.state_dir.join("latest_staged.txt"), format!("{}\n", staged.display())).map_err(|e| e.to_string())
    }) {
        u.finish_transaction(&tx_id, false, UpdateState::Failed, &e);
        return Err(e);
    }
    u.finish_transaction(&tx_id, true, UpdateState::Available, "Package downloaded and verified; ready to install");
    Ok(staged)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let u = Updater::default_system();
    let health_override = env::var("AEGIS_UPDATER_HEALTH_CMD").ok();

    let lock = if matches!(args.get(1).map(String::as_str), Some("check" | "download" | "install" | "install-offline"))
        || (args.get(1).map(String::as_str) == Some("channel") && args.get(2).map(String::as_str) == Some("set")) {
        match u.acquire_lock() {
            Ok(l) => Some(l),
            Err(e) => { eprintln!("{e}"); process::exit(1); }
        }
    } else { None };
    let res: Result<String, String> = match args.get(1).map(String::as_str) {
        Some("check") => agp_check(&u).map(|v| v.to_json_string()),
        Some("version") => Ok(aegis::BUILD_VERSION.to_string()),
        Some("status") => Ok(u.status_json().to_json_string()),
        Some("download") => agp_download(&u).map(|p| {
            obj(vec![
                ("ok", Value::Bool(true)),
                ("staged_dir", Value::String(p.to_string_lossy().into_owned())),
            ])
            .to_json_string()
        }),
        Some("verify") => {
            let dir = args
                .get(2)
                .map(PathBuf::from)
                .or_else(|| {
                    fs::read_to_string(u.state_dir.join("latest_staged.txt"))
                        .ok()
                        .map(|s| PathBuf::from(s.trim()))
                });
            match dir {
                Some(d) => u.verify_staged_dir(&d).map(|m| {
                    obj(vec![
                        ("ok", Value::Bool(true)),
                        ("verified_version", Value::String(m.version)),
                        ("key_id", Value::String(m.key_id)),
                        ("artifact_count", Value::Number(m.artifacts.len() as f64)),
                    ])
                    .to_json_string()
                }),
                None => Err("no staged update directory provided or found".into()),
            }
        }
        Some("install") => {
            let staged_res = if let Some(d) = args.get(2) {
                Ok(PathBuf::from(d))
            } else if let Ok(p) = fs::read_to_string(u.state_dir.join("latest_staged.txt")) {
                let sp = PathBuf::from(p.trim());
                let meta = u.read_json_obj(&u.check_meta_path());
                let target_v = meta.get("latest_verified_version").and_then(|v| v.as_str()).unwrap_or("");
                let staged_v = fs::read_to_string(sp.join("manifest.json")).ok()
                    .and_then(|r| ReleaseManifest::from_json_str(&r).ok())
                    .map(|m| m.version)
                    .unwrap_or_default();
                if sp.exists() && (!target_v.is_empty() && staged_v == target_v) {
                    Ok(sp)
                } else {
                    agp_download(&u)
                }
            } else {
                agp_download(&u)
            };
            staged_res.and_then(|s| {
                let target = fs::read_to_string(s.join("manifest.json")).ok()
                    .and_then(|r| ReleaseManifest::from_json_str(&r).ok())
                    .map(|m| m.version).unwrap_or_else(|| "staged".into());
                let tx_id = u.start_transaction(&target, 0);
                match u.install_from_staged_locked(&s, health_override.as_deref(), lock.as_ref().expect("install lock")) {
                    Ok(ver) => {
                        u.finish_transaction(&tx_id, true, UpdateState::Completed, &format!("Installed AEGIS {ver} successfully"));
                        Ok(obj(vec![
                            ("ok", Value::Bool(true)),
                            ("tx_id", Value::String(tx_id)),
                            ("installed_version", Value::String(ver)),
                        ])
                        .to_json_string())
                    }
                    Err(e) => {
                        u.finish_transaction(&tx_id, false, UpdateState::Failed, &e);
                        Err(e)
                    }
                }
            })
        }
        Some("install-offline") => {
            let Some(bundle) = args.get(2) else {
                eprintln!("usage: aegis-updater install-offline <AEGIS-x.y.z-amd64.agp>");
                drop(lock);
                process::exit(2);
            };
            let dest = u.state_dir.join("staged").join("offline");
            u.unpack_agp_bundle(Path::new(bundle), &dest)
                .and_then(|_| u.install_from_staged_locked(&dest, health_override.as_deref(), lock.as_ref().expect("offline lock")))
                .map(|ver| {
                    obj(vec![
                        ("ok", Value::Bool(true)),
                        ("installed_version", Value::String(ver)),
                        ("mode", Value::String("offline_agp".into())),
                    ])
                    .to_json_string()
                })
        }
        Some("history") => Ok(Value::Array(u.history(50)).to_json_string()),
        Some("rollback") => u.rollback().map(|v| {
            obj(vec![
                ("ok", Value::Bool(true)),
                ("restored_version", Value::String(v)),
            ])
            .to_json_string()
        }),
        Some("channel") => match args.get(2).map(String::as_str) {
            Some("list") => Ok(obj(vec![
                (
                    "channels",
                    Value::Array(CHANNELS.iter().map(|c| Value::String((*c).into())).collect()),
                ),
                ("active", Value::String(UpdateConfig::load(&u.config_path).channel)),
            ])
            .to_json_string()),
            Some("set") => {
                let ch = args.get(3).map(String::as_str).unwrap_or("");
                if !is_valid_channel(ch) {
                    Err(format!("invalid channel '{ch}' (valid: {})", CHANNELS.join(", ")))
                } else {
                    let mut cfg = UpdateConfig::load(&u.config_path);
                    cfg.channel = ch.into();
                    cfg.save(&u.config_path).map(|_| {
                        obj(vec![("ok", Value::Bool(true)), ("channel", Value::String(ch.into()))])
                            .to_json_string()
                    })
                }
            }
            _ => Err("usage: aegis-updater channel list|set <name>".into()),
        },
        Some("server") if args.get(2).map(String::as_str) == Some("status") => {
            let cfg = UpdateConfig::load(&u.config_path);
            let url = format!("{}/health", cfg.server_url.trim_end_matches('/'));
            curl_call(&url, None, None, cfg.verify_tls)
        }
        Some("protocol") if args.get(2).map(String::as_str) == Some("info") => Ok(obj(vec![
            ("protocol", Value::String(AGP_PROTOCOL.into())),
            ("version", Value::String(AGP_VERSION.into())),
            (
                "capabilities",
                Value::Array(
                    DEFAULT_CAPABILITIES
                        .iter()
                        .map(|c| Value::String((*c).into()))
                        .collect(),
                ),
            ),
            (
                "reserved_extensions",
                Value::Array(
                    RESERVED_EXTENSIONS
                        .iter()
                        .map(|e| Value::String((*e).into()))
                        .collect(),
                ),
            ),
        ])
        .to_json_string()),
        Some("keygen") => match (args.get(2), args.get(3)) {
            (Some(priv_p), Some(pub_p)) => generate_ed25519_keypair(Path::new(priv_p), Path::new(pub_p))
                .map(|_| obj(vec![("ok", Value::Bool(true))]).to_json_string()),
            _ => Err("usage: aegis-updater keygen <priv.key> <pub.key>".into()),
        },
        Some("sign") => match (args.get(2), args.get(3), args.get(4)) {
            (Some(k), Some(f), Some(out)) => sign_file_ed25519(Path::new(k), Path::new(f), Path::new(out))
                .map(|_| obj(vec![("ok", Value::Bool(true))]).to_json_string()),
            _ => Err("usage: aegis-updater sign <priv.key> <file> <sig.out>".into()),
        },
        Some("sha256") => match args.get(2) {
            Some(f) => sha256_file(Path::new(f))
                .map(|h| json::escape_string(&h)),
            None => Err("usage: aegis-updater sha256 <file>".into()),
        },
        _ => {
            eprintln!("usage: aegis-updater check|status|download|verify|install|install-offline|history|rollback|channel|server status|protocol info|keygen|sign|sha256");
            process::exit(2);
        }
    };

    drop(lock);
    match res {
        Ok(out) => println!("{out}"),
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":{}}}", json::escape_string(&e));
            process::exit(1);
        }
    }
}
