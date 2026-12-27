//! `aegis-cluster` — Administrative CLI for AEGIS High Availability & Cluster (AGP v1.1).
#![forbid(unsafe_code)]

use aegis::{
    cluster::{default_cluster_state_path, init_cluster_ca, ClusterMode, ClusterState},
    json::{obj, Value},
};
use std::{env, path::PathBuf, process};

fn main() {
    let args: Vec<String> = env::args().collect();
    let state_path = default_cluster_state_path();
    let cert_dir = PathBuf::from(
        env::var("AEGIS_CLUSTER_CERTS").unwrap_or_else(|_| "/var/lib/aegis/cluster/certs".into()),
    );
    let mut st = ClusterState::load_from(&state_path);

    let res: Result<String, String> = match (
        args.get(1).map(String::as_str),
        args.get(2).map(String::as_str),
    ) {
        (Some("status"), _) | (Some("nodes"), _) | (Some("diagnostics"), _) => {
            Ok(st.status_json().to_json_string())
        }
        (Some("health"), _) => {
            let full = st.status_json();
            Ok(obj(vec![
                ("quorum_ok", full.get("quorum_ok").cloned().unwrap_or(Value::Bool(false))),
                ("leader_id", full.get("leader_id").cloned().unwrap_or(Value::Null)),
                ("voters_healthy", full.get("voters_healthy").cloned().unwrap_or(Value::Number(0.0))),
                ("voters_total", full.get("voters_total").cloned().unwrap_or(Value::Number(0.0))),
            ])
            .to_json_string())
        }
        (Some("quorum"), _) => {
            let full = st.status_json();
            Ok(obj(vec![
                ("quorum_ok", full.get("quorum_ok").cloned().unwrap_or(Value::Bool(false))),
                ("quorum_required", full.get("quorum_required").cloned().unwrap_or(Value::Number(0.0))),
                ("voters_healthy", full.get("voters_healthy").cloned().unwrap_or(Value::Number(0.0))),
                ("voters_total", full.get("voters_total").cloned().unwrap_or(Value::Number(0.0))),
            ])
            .to_json_string())
        }
        (Some("sync"), Some("status")) => Ok(obj(vec![
            ("sync_revision", Value::Number(st.sync_revision as f64)),
            ("sync_hash", Value::String(st.sync_hash.clone())),
            (
                "sync_diverged",
                st.status_json()
                    .get("sync_diverged")
                    .cloned()
                    .unwrap_or(Value::Bool(false)),
            ),
        ])
        .to_json_string()),
        (Some("certificate"), Some("status")) => Ok(obj(vec![
            ("ca_present", Value::Bool(cert_dir.join("cluster-ca.crt").exists())),
            (
                "revoked_count",
                Value::Number(st.revoked_nodes.len() as f64),
            ),
        ])
        .to_json_string()),
        (Some("maintenance"), Some("status")) => {
            let nodes: Vec<Value> = st
                .nodes
                .values()
                .filter(|n| n.role == aegis::cluster::NodeRole::Maintenance)
                .map(|n| Value::String(n.node_id.clone()))
                .collect();
            Ok(obj(vec![("maintenance_nodes", Value::Array(nodes))]).to_json_string())
        }
        (Some("maintenance"), Some("on")) => {
            let default_nid = st.local_node_id.clone();
            let nid = args.get(3).map(String::as_str).unwrap_or(&default_nid);
            st.set_maintenance(nid, true)
                .and_then(|_| st.save_to(&state_path))
                .map(|_| "{\"ok\":true,\"maintenance\":true}".into())
        }
        (Some("maintenance"), Some("off")) => {
            let default_nid = st.local_node_id.clone();
            let nid = args.get(3).map(String::as_str).unwrap_or(&default_nid);
            st.set_maintenance(nid, false)
                .and_then(|_| st.save_to(&state_path))
                .map(|_| "{\"ok\":true,\"maintenance\":false}".into())
        }
        (Some("failover"), Some("status")) => Ok(obj(vec![
            (
                "leader_id",
                st.leader_id
                    .as_ref()
                    .map(|s| Value::String(s.clone()))
                    .unwrap_or(Value::Null),
            ),
            ("term", Value::Number(st.term as f64)),
            (
                "last_failover_reason",
                Value::String(st.last_failover_reason.clone()),
            ),
        ])
        .to_json_string()),
        (Some("failover"), Some("trigger")) => {
            let target = args.get(3).map(String::as_str).unwrap_or("");
            st.planned_failover(target)
                .and_then(|_| st.save_to(&state_path))
                .map(|_| obj(vec![("ok", Value::Bool(true)), ("new_leader", Value::String(target.into()))]).to_json_string())
        }
        (Some("update"), Some("status")) => {
            let can = st
                .nodes
                .keys()
                .map(|k| (k.clone(), st.can_rolling_upgrade_node(k).is_ok()))
                .collect::<Vec<_>>();
            Ok(obj(vec![(
                "rolling_update_eligibility",
                Value::Array(
                    can.into_iter()
                        .map(|(n, ok)| obj(vec![("node_id", Value::String(n)), ("eligible", Value::Bool(ok))]))
                        .collect(),
                ),
            )])
            .to_json_string())
        }
        (Some("init"), Some(cid)) => {
            let node_id = args.get(3).map(String::as_str).unwrap_or("fw-01");
            let addr = args.get(4).map(String::as_str).unwrap_or("127.0.0.1:8095");
            st.init_cluster(cid, node_id, addr, "0.2.0", ClusterMode::ActiveStandby)
                .and_then(|_| init_cluster_ca(&cert_dir, cid))
                .and_then(|_| st.save_to(&state_path))
                .map(|_| st.status_json().to_json_string())
        }
        (Some("invite"), _) => st
            .create_invite(900)
            .and_then(|tok| st.save_to(&state_path).map(|_| tok))
            .map(|tok| obj(vec![("ok", Value::Bool(true)), ("invite_token", Value::String(tok))]).to_json_string()),
        (Some("approve"), Some(nid)) => st
            .approve_node(nid)
            .and_then(|fp| st.save_to(&state_path).map(|_| fp))
            .map(|fp| obj(vec![("ok", Value::Bool(true)), ("cert_fingerprint", Value::String(fp))]).to_json_string()),
        (Some("revoke"), Some(nid)) => st
            .revoke_node(nid)
            .and_then(|_| st.save_to(&state_path))
            .map(|_| obj(vec![("ok", Value::Bool(true)), ("revoked", Value::String(nid.into()))]).to_json_string()),
        _ => {
            eprintln!("usage: aegis-cluster status|nodes|health|quorum|sync status|certificate status|maintenance status|on|off|failover status|trigger <node>|update status|diagnostics|init <cluster_id> [node_id] [addr]|invite|approve <node>|revoke <node>");
            process::exit(2);
        }
    };

    match res {
        Ok(out) => println!("{out}"),
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
            process::exit(1);
        }
    }
}
