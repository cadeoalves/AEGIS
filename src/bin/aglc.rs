//! `aglc` — CLI static verifier and IR compiler for AGL (AEGIS Guard Language).
#![forbid(unsafe_code)]

use aegis::agl::check_and_compile;
use std::{env, fs, process};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 || !matches!(args[1].as_str(), "check" | "compile") {
        eprintln!("usage: aglc check|compile <policy.agl>");
        process::exit(2);
    }
    let src = match fs::read_to_string(&args[2]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("aglc: failed to read '{}': {e}", args[2]);
            process::exit(1);
        }
    };
    match check_and_compile(&src) {
        Ok(ir) => {
            if args[1] == "compile" {
                println!("{}", ir.to_json().to_json_string());
            } else {
                println!(
                    "OK: AGL v{} verified ({} bindings, {} firewall rules, {} dns rules)",
                    ir.version,
                    ir.bindings.len(),
                    ir.firewall_rules.len(),
                    ir.dns_rules.len()
                );
            }
        }
        Err(diags) => {
            for d in diags {
                eprintln!("{d}");
            }
            process::exit(1);
        }
    }
}
