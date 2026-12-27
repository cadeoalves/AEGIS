//! `aegis-update-server` — Official AEGIS Protocol (AGP v1.0) Update Distribution Server.
//!
//! Endpoints:
//! - `GET  /health`
//! - `GET  /agp/v1/`            (protocol metadata)
//! - `POST /agp/v1/`            (AGP_HELLO, AGP_CAPABILITIES, AGP_VERSION, AGP_UPDATE_CHECK, AGP_MANIFEST, AGP_STATUS)
//! - `GET  /releases/...`       (immutable artifacts, Range / 206 resume support)
//! - `GET  /channels/...`       (channel metadata, short cache for revocation)
//! - `GET  /metadata/...`       (TUF-like root/targets/snapshot/timestamp, short cache)
//! - `GET  /keys/...`           (public verification keys ONLY — never holds private root key!)
#![forbid(unsafe_code)]

use aegis::{
    agp::{
        is_valid_channel, AgpEnvelope, AgpError, AgpMessageType, ReplayGuard, SemVer,
        AGP_PROTOCOL, AGP_VERSION, CHANNELS, DEFAULT_CAPABILITIES,
    },
    json::{self, obj, Value},
};
use std::{
    env,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    net::{TcpListener, TcpStream},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

struct ServerState {
    repo_dir: PathBuf,
    replay: ReplayGuard,
}

fn safe_join(base: &Path, rel: &str) -> Option<PathBuf> {
    let trimmed = rel.trim_start_matches('/');
    let mut path = base.to_path_buf();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(c) => path.push(c),
            _ => return None,
        }
    }
    if path.starts_with(base) {
        Some(path)
    } else {
        None
    }
}

fn write_http(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, String)],
) {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nAccept-Ranges: bytes\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

fn serve_file(stream: &mut TcpStream, path: &Path, cache_control: &str, range_hdr: Option<&str>) {
    if !path.is_file() {
        let err = AgpEnvelope::error("http", &AgpError::new("AGP011", "resource not found", false));
        write_http(
            stream,
            "404 Not Found",
            "application/json",
            err.to_json().to_json_string().as_bytes(),
            &[("Cache-Control", "no-store".into())],
        );
        return;
    }
    let Ok(mut f) = File::open(path) else {
        write_http(stream, "500 Internal Server Error", "text/plain", b"open failed", &[]);
        return;
    };
    let Ok(meta) = f.metadata() else {
        return;
    };
    let total = meta.len();
    let ctype = match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "json" => "application/json; charset=utf-8",
        "md" | "txt" | "sig" | "pub" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    };

    // Support HTTP Byte-Range requests (resumable downloads).
    if let Some(rh) = range_hdr {
        if let Some(spec) = rh.strip_prefix("bytes=") {
            if let Some((start_s, end_s)) = spec.split_once('-') {
                let start: u64 = start_s.trim().parse().unwrap_or(0);
                let end: u64 = end_s
                    .trim()
                    .parse()
                    .ok()
                    .map(|e: u64| e.min(total.saturating_sub(1)))
                    .unwrap_or_else(|| total.saturating_sub(1));
                if start <= end && start < total {
                    let len = end - start + 1;
                    if f.seek(SeekFrom::Start(start)).is_ok() {
                        let mut buf = vec![0u8; len as usize];
                        if f.read_exact(&mut buf).is_ok() {
                            write_http(
                                stream,
                                "206 Partial Content",
                                ctype,
                                &buf,
                                &[
                                    ("Cache-Control", cache_control.into()),
                                    ("Content-Range", format!("bytes {start}-{end}/{total}")),
                                ],
                            );
                            return;
                        }
                    }
                }
            }
        }
    }

    let mut data = Vec::with_capacity(total as usize);
    if f.read_to_end(&mut data).is_err() {
        return;
    }
    write_http(
        stream,
        "200 OK",
        ctype,
        &data,
        &[("Cache-Control", cache_control.into())],
    );
}

fn handle_agp_post(st: &mut ServerState, raw_body: &str) -> (&'static str, AgpEnvelope) {
    let env = match AgpEnvelope::parse_and_validate(raw_body) {
        Ok(e) => e,
        Err(err) => return ("400 Bad Request", AgpEnvelope::error("invalid", &err)),
    };
    if let Err(err) = st.replay.check_and_record(&env.request_id) {
        return ("409 Conflict", AgpEnvelope::error(&env.request_id, &err));
    }

    match env.message_type {
        AgpMessageType::Hello | AgpMessageType::Capabilities => (
            "200 OK",
            AgpEnvelope::new(
                AgpMessageType::Capabilities,
                &env.request_id,
                obj(vec![
                    ("server", Value::String("aegis-update-server".into())),
                    ("protocol", Value::String(AGP_PROTOCOL.into())),
                    ("protocol_version", Value::String(AGP_VERSION.into())),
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
                        "channels",
                        Value::Array(CHANNELS.iter().map(|c| Value::String((*c).into())).collect()),
                    ),
                ]),
            ),
        ),
        AgpMessageType::Version | AgpMessageType::Status => (
            "200 OK",
            AgpEnvelope::new(
                AgpMessageType::Status,
                &env.request_id,
                obj(vec![
                    ("status", Value::String("operational".into())),
                    ("protocol_version", Value::String(AGP_VERSION.into())),
                    ("signing_model", Value::String("ed25519-tuf".into())),
                ]),
            ),
        ),
        AgpMessageType::UpdateCheck => {
            let channel = env.payload.get_str("channel").unwrap_or("beta");
            if !is_valid_channel(channel) {
                return (
                    "400 Bad Request",
                    AgpEnvelope::error(
                        &env.request_id,
                        &AgpError::new("AGP012", format!("invalid channel '{channel}'"), false),
                    ),
                );
            }
            let current = env.payload.get_str("current_version").unwrap_or("0.0.0");
            let arch = env.payload.get_str("architecture").unwrap_or("amd64");
            let latest_path = st
                .repo_dir
                .join("channels")
                .join(channel)
                .join(format!("{arch}.json"));
            let Ok(raw) = fs::read_to_string(&latest_path) else {
                return (
                    "200 OK",
                    AgpEnvelope::new(
                        AgpMessageType::UpdateCheck,
                        &env.request_id,
                        obj(vec![
                            ("update_available", Value::Bool(false)),
                            ("channel", Value::String(channel.into())),
                            ("architecture", Value::String(arch.into())),
                            ("reason", Value::String("no release published for channel/arch".into())),
                        ]),
                    ),
                );
            };
            let Ok(info) = json::parse(&raw) else {
                return (
                    "500 Internal Server Error",
                    AgpEnvelope::error(
                        &env.request_id,
                        &AgpError::new("AGP013", "corrupt channel index", true),
                    ),
                );
            };
            let latest_ver = info.get_str("version").unwrap_or("0.0.0");
            let update_avail = match (SemVer::parse(current), SemVer::parse(latest_ver)) {
                (Some(c), Some(l)) => l > c,
                _ => false,
            };
            (
                "200 OK",
                AgpEnvelope::new(
                    AgpMessageType::UpdateCheck,
                    &env.request_id,
                    obj(vec![
                        ("update_available", Value::Bool(update_avail)),
                        ("current_version", Value::String(current.into())),
                        ("latest_version", Value::String(latest_ver.into())),
                        ("channel", Value::String(channel.into())),
                        ("architecture", Value::String(arch.into())),
                        (
                            "manifest_url",
                            Value::String(format!("/releases/{latest_ver}/manifest.json")),
                        ),
                        (
                            "signature_url",
                            Value::String(format!("/releases/{latest_ver}/manifest.sig")),
                        ),
                        ("channel_info", info),
                    ]),
                ),
            )
        }
        AgpMessageType::Manifest => {
            let ver = env.payload.get_str("version").unwrap_or("");
            if SemVer::parse(ver).is_none() {
                return (
                    "400 Bad Request",
                    AgpEnvelope::error(
                        &env.request_id,
                        &AgpError::new("AGP007", "invalid version", false),
                    ),
                );
            }
            let mp = st.repo_dir.join("releases").join(ver).join("manifest.json");
            match fs::read_to_string(&mp).and_then(|s| json::parse(&s).map_err(std::io::Error::other)) {
                Ok(m) => (
                    "200 OK",
                    AgpEnvelope::new(AgpMessageType::Manifest, &env.request_id, m),
                ),
                Err(_) => (
                    "404 Not Found",
                    AgpEnvelope::error(
                        &env.request_id,
                        &AgpError::new("AGP011", format!("manifest not found for {ver}"), false),
                    ),
                ),
            }
        }
        other => (
            "403 Forbidden",
            AgpEnvelope::error(
                &env.request_id,
                &AgpError::new(
                    "AGP014",
                    format!("operation '{}' is local-only and forbidden remotely", other.as_str()),
                    false,
                ),
            ),
        ),
    }
}

fn handle(mut stream: TcpStream, state: Arc<Mutex<ServerState>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut expected = None;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 256 * 1024 {
                    write_http(&mut stream, "413 Payload Too Large", "text/plain", b"too large", &[]);
                    return;
                }
                if expected.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        expected = Some(pos + 4 + cl);
                    }
                }
                if let Some(w) = expected {
                    if raw.len() >= w {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }

    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return;
    };
    let head_str = String::from_utf8_lossy(&raw[..pos]);
    let mut lines = head_str.lines();
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
    let range_hdr = lines
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("range") {
                Some(v.trim().to_string())
            } else {
                None
            }
        });
    let body = String::from_utf8_lossy(&raw[pos + 4..]).into_owned();

    if method == "GET" && (path == "/" || path == "/health") {
        let info = obj(vec![
            ("service", Value::String("aegis-update-server".into())),
            ("status", Value::String("ok".into())),
            ("protocol", Value::String(AGP_PROTOCOL.into())),
            ("protocol_version", Value::String(AGP_VERSION.into())),
        ]);
        write_http(
            &mut stream,
            "200 OK",
            "application/json; charset=utf-8",
            info.to_json_string().as_bytes(),
            &[("Cache-Control", "no-store".into())],
        );
        return;
    }

    if path == "/agp/v1/" || path == "/agp/v1" {
        if method == "GET" {
            let info = obj(vec![
                ("protocol", Value::String(AGP_PROTOCOL.into())),
                ("protocol_version", Value::String(AGP_VERSION.into())),
                (
                    "channels",
                    Value::Array(CHANNELS.iter().map(|c| Value::String((*c).into())).collect()),
                ),
            ]);
            write_http(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                info.to_json_string().as_bytes(),
                &[("Cache-Control", "max-age=60".into())],
            );
            return;
        }
        if method == "POST" {
            let (status, env) = {
                let Ok(mut st) = state.lock() else { return };
                handle_agp_post(&mut st, &body)
            };
            write_http(
                &mut stream,
                status,
                "application/json; charset=utf-8",
                env.to_json().to_json_string().as_bytes(),
                &[("Cache-Control", "no-store".into())],
            );
            return;
        }
    }

    let repo_dir = {
        let Ok(st) = state.lock() else { return };
        st.repo_dir.clone()
    };

    if method == "GET" {
        for (prefix, cache) in [
            ("/releases/", "public, max-age=31536000, immutable"),
            ("/channels/", "public, max-age=60"),
            ("/metadata/", "public, max-age=60"),
            ("/keys/", "public, max-age=300"),
            ("/security/", "public, max-age=60"),
        ] {
            if path.starts_with(prefix) {
                if let Some(target) = safe_join(&repo_dir, path) {
                    serve_file(&mut stream, &target, cache, range_hdr.as_deref());
                } else {
                    write_http(&mut stream, "400 Bad Request", "text/plain", b"invalid path", &[]);
                }
                return;
            }
        }
    }

    write_http(
        &mut stream,
        "404 Not Found",
        "application/json",
        AgpEnvelope::error("http", &AgpError::new("AGP011", "endpoint not found", false))
            .to_json()
            .to_json_string()
            .as_bytes(),
        &[("Cache-Control", "no-store".into())],
    );
}

fn main() -> std::io::Result<()> {
    let bind = env::var("AEGIS_UPDATE_SERVER_BIND").unwrap_or_else(|_| "127.0.0.1:8090".into());
    let repo_dir = PathBuf::from(
        env::var("AEGIS_UPDATE_REPO_DIR").unwrap_or_else(|_| "/var/lib/aegis-update-repo".into()),
    );
    fs::create_dir_all(&repo_dir)?;
    let state = Arc::new(Mutex::new(ServerState {
        repo_dir: repo_dir.clone(),
        replay: ReplayGuard::default(),
    }));
    let listener = TcpListener::bind(&bind)?;
    println!(
        "aegis-update-server (AGP v{AGP_VERSION}) listening on http://{bind} (repo={})",
        repo_dir.display()
    );
    for incoming in listener.incoming() {
        if let Ok(stream) = incoming {
            let st = Arc::clone(&state);
            thread::spawn(move || handle(stream, st));
        }
    }
    Ok(())
}
