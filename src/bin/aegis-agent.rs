//! `aegis-agent` — Distributed AEGIS Defense Fabric Linux Agent (`v0.5.0-beta.1`).
//! Strictly NO arbitrary remote shell execution. Preserves last-known-good local policy offline.
#![forbid(unsafe_code)]

use aegis::defense_fabric::{
    check_baseline_drift, create_baseline, discover_local_applications, discover_nginx_sites,
    probe_container_platforms, render_app_egress_nft,
};
use aegis::json::{self, obj, Value};
use aegis::omnidefense::{entropy_sources_status, integrity_check_json};
use aegis::signing::verify_file_ed25519;
use std::env;
use std::fs;
use std::path::Path;
use std::process;

fn print_help() {
    eprintln!(
        "aegis-agent (AEGIS Defense Fabric Distributed Agent)\n\
         Usage:\n\
           aegis-agent status\n\
           aegis-agent discover\n\
           aegis-agent nginx-audit\n\
           aegis-agent verify-policy <policy.json> <policy.sig> <root.pub>\n\
           aegis-agent baseline-create <dir> <out.json>\n\
           aegis-agent baseline-check <baseline.json>\n\
           aegis-agent render-egress-nft <allow_csv> <deny_csv>"
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_help();
        process::exit(1);
    }
    match args[1].as_str() {
        "status" => {
            let out = obj(vec![
                ("agent", Value::String("aegis-agent".into())),
                ("protocol", Value::String("AAP/1.0".into())),
                ("offline_autonomy", Value::Bool(true)),
                ("remote_root_shell", Value::Bool(false)),
                ("entropy", entropy_sources_status()),
                ("integrity", integrity_check_json()),
                ("containers", probe_container_platforms()),
            ]);
            println!("{}", out.to_json_string());
        }
        "discover" => {
            let out = obj(vec![
                ("applications", Value::Array(discover_local_applications())),
                ("nginx", discover_nginx_sites()),
                ("containers", probe_container_platforms()),
            ]);
            println!("{}", out.to_json_string());
        }
        "nginx-audit" => {
            println!("{}", discover_nginx_sites().to_json_string());
        }
        "verify-policy" => {
            if args.len() < 5 {
                print_help();
                process::exit(1);
            }
            let pol = Path::new(&args[2]);
            let sig = Path::new(&args[3]);
            let pubk = Path::new(&args[4]);
            match verify_file_ed25519(pubk, pol, sig) {
                Ok(()) => {
                    println!("{}", obj(vec![("verified", Value::Bool(true)), ("alg", Value::String("Ed25519".into()))]).to_json_string());
                }
                Err(e) => {
                    eprintln!("{}", obj(vec![("verified", Value::Bool(false)), ("error", Value::String(e))]).to_json_string());
                    process::exit(2);
                }
            }
        }
        "baseline-create" => {
            if args.len() < 4 { print_help(); process::exit(1); }
            match create_baseline(Path::new(&args[2])) {
                Ok(b) => {
                    if let Err(e) = fs::write(&args[3], b.to_json_string()) {
                        eprintln!("write failed: {e}"); process::exit(1);
                    }
                    println!("{}", b.to_json_string());
                }
                Err(e) => { eprintln!("{e}"); process::exit(1); }
            }
        }
        "baseline-check" => {
            if args.len() < 3 { print_help(); process::exit(1); }
            let raw = fs::read_to_string(&args[2]).unwrap_or_else(|e| { eprintln!("{e}"); process::exit(1); });
            let parsed = json::parse(&raw).unwrap_or_else(|e| { eprintln!("{e}"); process::exit(1); });
            let res = check_baseline_drift(&parsed);
            println!("{}", res.to_json_string());
            if res.get_bool("in_compliance") != Some(true) { process::exit(3); }
        }
        "render-egress-nft" => {
            let allow: Vec<String> = args.get(2).map(|s| s.split(',').filter(|x| !x.is_empty()).map(|x| x.trim().to_string()).collect()).unwrap_or_default();
            let deny: Vec<String> = args.get(3).map(|s| s.split(',').filter(|x| !x.is_empty()).map(|x| x.trim().to_string()).collect()).unwrap_or_default();
            match render_app_egress_nft(&allow, &deny) {
                Ok(nft) => print!("{nft}"),
                Err(e) => { eprintln!("{e}"); process::exit(1); }
            }
        }
        _ => { print_help(); process::exit(1); }
    }
}
