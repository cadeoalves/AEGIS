//! `aegis-clusterd` — AEGIS High Availability Cluster Daemon (AGP v1.1).
//!
//! - Speaks structured `AGP_CLUSTER` JSON messages over a dedicated sync listener (`AEGIS_CLUSTER_BIND`)
//! - Supports `AEGIS_CLUSTER_ROLE=witness` for lightweight quorum arbitration without traffic forwarding
//! - Enforces token auth (separate from release-signing keys), replay protection, quorum & fencing
//! - Never executes arbitrary remote shell commands
//! - Persists cluster state atomically to `/var/lib/aegis/cluster/state.json`
#![forbid(unsafe_code)]

use aegis::{
    agp::{ClusterEnvelope, ClusterMessageType, AGP_VERSION},
    auth::constant_time_eq,
    cluster::{default_cluster_state_path, init_cluster_ca, ClusterMode, ClusterState},
    json::{obj, Value},
};
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

struct DaemonState {
    cluster: ClusterState,
    state_path: PathBuf,
    _cert_dir: PathBuf,
    is_witness: bool,
}

impl DaemonState {
    fn reload(&mut self) {
        if self.state_path.exists() {
            let loaded = ClusterState::load_from(&self.state_path);
            if !loaded.cluster_id.is_empty() || self.cluster.cluster_id.is_empty() {
                self.cluster = loaded;
            }
        }
    }

    fn save(&self) {
        let _ = self.cluster.save_to(&self.state_path);
    }
}

fn send_agp_msg(addr: &str, env: &ClusterEnvelope) -> Result<Value, String> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().map_err(|e| format!("bad peer addr '{addr}': {e}"))?,
        Duration::from_millis(1200),
    )
    .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
    let line = format!("{}\n", env.to_json().to_json_string());
    stream.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    reader.read_line(&mut resp).map_err(|e| e.to_string())?;
    aegis::json::parse(resp.trim()).map_err(|e| e.to_string())
}

fn handle_peer(mut stream: TcpStream, shared: Arc<Mutex<DaemonState>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }

    let env = match ClusterEnvelope::parse_and_validate(line.trim()) {
        Ok(e) => e,
        Err(err) => {
            let reply = ClusterEnvelope::new(
                ClusterMessageType::Error,
                "unknown",
                "local",
                0,
                0,
                "",
                err.to_json(),
            );
            let _ = writeln!(stream, "{}", reply.to_json().to_json_string());
            return;
        }
    };

    let reply = {
        let Ok(mut st) = shared.lock() else { return };
        st.reload();
        let cid = st.cluster.cluster_id.clone();
        let lid = st.cluster.local_node_id.clone();
        let term = st.cluster.term;

        match env.message_type {
            ClusterMessageType::Hello => ClusterEnvelope::new(
                ClusterMessageType::Status,
                cid,
                lid,
                0,
                term,
                "",
                obj(vec![
                    ("protocol_version", Value::String(AGP_VERSION.into())),
                    ("witness", Value::Bool(st.is_witness)),
                    ("mode", Value::String(st.cluster.mode.as_str().into())),
                ]),
            ),
            ClusterMessageType::Join => {
                let addr = env.payload.get_str("address").unwrap_or("");
                let ver = env.payload.get_str("version").unwrap_or("0.2.0");
                let is_w = env.payload.get_bool("is_witness").unwrap_or(false);
                match st.cluster.request_join(&env.node_id, addr, ver, &env.auth_token, is_w) {
                    Ok(()) => {
                        st.save();
                        ClusterEnvelope::new(
                            ClusterMessageType::Join,
                            cid,
                            lid,
                            env.sequence,
                            term,
                            "",
                            obj(vec![("status", Value::String("PENDING_APPROVAL".into()))]),
                        )
                    }
                    Err(e) => ClusterEnvelope::new(
                        ClusterMessageType::Error,
                        cid,
                        lid,
                        env.sequence,
                        term,
                        "",
                        obj(vec![("error", Value::String(e))]),
                    ),
                }
            }
            ClusterMessageType::Heartbeat => {
                // Authenticate peer using cluster shared token (in addition to mTLS in full deploy)
                if !st.cluster.cluster_token.is_empty()
                    && !constant_time_eq(env.auth_token.as_bytes(), st.cluster.cluster_token.as_bytes())
                {
                    ClusterEnvelope::new(
                        ClusterMessageType::Error,
                        cid,
                        lid,
                        env.sequence,
                        term,
                        "",
                        obj(vec![("error", Value::String("invalid cluster auth token".into()))]),
                    )
                } else {
                    let fw = env.payload.get_bool("firewall").unwrap_or(true);
                    let dns = env.payload.get_bool("dns").unwrap_or(true);
                    let web = env.payload.get_bool("web").unwrap_or(true);
                    let rev = env.payload.get_u64("config_revision").unwrap_or(0);
                    let hash = env.payload.get_str("config_hash").unwrap_or("");
                    match st.cluster.process_heartbeat(&env.node_id, env.sequence, env.term, fw, dns, web, rev, hash) {
                        Ok(()) => {
                            st.save();
                            ClusterEnvelope::new(
                                ClusterMessageType::Leader,
                                cid,
                                lid,
                                env.sequence,
                                st.cluster.term,
                                "",
                                obj(vec![
                                    ("ok", Value::Bool(true)),
                                    ("quorum_ok", Value::Bool(st.cluster.quorum_ok)),
                                    (
                                        "leader_id",
                                        st.cluster
                                            .leader_id
                                            .as_ref()
                                            .map(|s| Value::String(s.clone()))
                                            .unwrap_or(Value::Null),
                                    ),
                                    ("sync_revision", Value::Number(st.cluster.sync_revision as f64)),
                                    ("sync_hash", Value::String(st.cluster.sync_hash.clone())),
                                ]),
                            )
                        }
                        Err(e) => ClusterEnvelope::new(
                            ClusterMessageType::Error,
                            cid,
                            lid,
                            env.sequence,
                            term,
                            "",
                            obj(vec![("error", Value::String(e))]),
                        ),
                    }
                }
            }
            ClusterMessageType::Status | ClusterMessageType::Health => ClusterEnvelope::new(
                ClusterMessageType::Status,
                cid,
                lid,
                env.sequence,
                term,
                "",
                st.cluster.status_json(),
            ),
            other => ClusterEnvelope::new(
                ClusterMessageType::Error,
                cid,
                lid,
                env.sequence,
                term,
                "",
                obj(vec![(
                    "error",
                    Value::String(format!("operation '{}' requires local admin authorization", other.as_str())),
                )]),
            ),
        }
    };

    let _ = writeln!(stream, "{}", reply.to_json().to_json_string());
}

fn main() -> std::io::Result<()> {
    let bind = env::var("AEGIS_CLUSTER_BIND").unwrap_or_else(|_| "127.0.0.1:8095".into());
    let state_path = default_cluster_state_path();
    let cert_dir = PathBuf::from(
        env::var("AEGIS_CLUSTER_CERTS").unwrap_or_else(|_| "/var/lib/aegis/cluster/certs".into()),
    );
    let is_witness = env::var("AEGIS_CLUSTER_ROLE").as_deref() == Ok("witness");
    let auto_init = env::var("AEGIS_CLUSTER_INIT_ID").ok();
    let local_node_id = env::var("AEGIS_NODE_ID").unwrap_or_else(|_| "node-01".into());

    if let Some(p) = state_path.parent() {
        fs::create_dir_all(p)?;
    }
    let mut cluster = ClusterState::load_from(&state_path);
    if cluster.cluster_id.is_empty() {
        if let Some(cid) = auto_init {
            let mode = if is_witness {
                ClusterMode::ActiveStandby
            } else {
                ClusterMode::ActiveStandby
            };
            let _ = cluster.init_cluster(&cid, &local_node_id, &bind, "0.2.0", mode);
            let _ = init_cluster_ca(&cert_dir, &cid);
            let _ = cluster.save_to(&state_path);
        } else {
            cluster.local_node_id = local_node_id.clone();
            let _ = cluster.save_to(&state_path);
        }
    }

    let shared = Arc::new(Mutex::new(DaemonState {
        cluster,
        state_path,
        _cert_dir: cert_dir,
        is_witness,
    }));

    // Heartbeat sender & failure detector loop.
    let bg = Arc::clone(&shared);
    thread::spawn(move || {
        let mut seq: u64 = 1;
        loop {
            thread::sleep(Duration::from_millis(750));
            let (peers, cid, lid, term, tok, rev, hash) = {
                let Ok(mut st) = bg.lock() else { continue };
                st.reload();
                if st.cluster.mode == ClusterMode::Standalone || st.cluster.cluster_id.is_empty() {
                    continue;
                }
                let list: Vec<(String, String)> = st
                    .cluster
                    .nodes
                    .values()
                    .filter(|n| n.node_id != st.cluster.local_node_id && !n.address.is_empty() && !st.cluster.revoked_nodes.contains(&n.node_id))
                    .map(|n| (n.node_id.clone(), n.address.clone()))
                    .collect();
                (
                    list,
                    st.cluster.cluster_id.clone(),
                    st.cluster.local_node_id.clone(),
                    st.cluster.term,
                    st.cluster.cluster_token.clone(),
                    st.cluster.sync_revision,
                    st.cluster.sync_hash.clone(),
                )
            };
            if peers.is_empty() {
                continue;
            }
            seq = seq.saturating_add(1);
            let hb = ClusterEnvelope::new(
                ClusterMessageType::Heartbeat,
                &cid,
                &lid,
                seq,
                term,
                &tok,
                obj(vec![
                    ("firewall", Value::Bool(true)),
                    ("dns", Value::Bool(true)),
                    ("web", Value::Bool(true)),
                    ("config_revision", Value::Number(rev as f64)),
                    ("config_hash", Value::String(hash)),
                ]),
            );
            for (peer_id, peer_addr) in peers {
                if send_agp_msg(&peer_addr, &hb).is_err() {
                    if let Ok(mut st) = bg.lock() {
                        let _ = st.cluster.tick_failure_detection(&peer_id);
                        st.save();
                    }
                }
            }
        }
    });

    let listener = TcpListener::bind(&bind)?;
    println!(
        "aegis-clusterd (AGP v{AGP_VERSION}) listening on {bind} (role={}, node={})",
        if is_witness { "witness" } else { "firewall" },
        local_node_id
    );
    for incoming in listener.incoming() {
        if let Ok(stream) = incoming {
            let st = Arc::clone(&shared);
            thread::spawn(move || handle_peer(stream, st));
        }
    }
    Ok(())
}
