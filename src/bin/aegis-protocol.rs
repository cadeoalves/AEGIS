//! `aegis-protocol` — Structured diagnostic CLI for the AEGIS Native Protocol Suite.
#![forbid(unsafe_code)]

use aegis::protocols;
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("status");
    match cmd {
        "list" | "status" | "capabilities" => {
            println!("{}", protocols::registry_json().to_json_string());
        }
        "validate" | "test" | "diagnostics" => {
            let res = protocols::validate_suite();
            println!("{}", res.to_json_string());
            let passed = res.get_u64("passed").unwrap_or(0);
            let total = res.get_u64("total").unwrap_or(1);
            if passed == 0 || passed < 3 {
                std::process::exit(1);
            }
            let _ = total;
        }
        _ => {
            eprintln!("Usage: aegis-protocol [list|status|capabilities|validate|test|diagnostics]");
            std::process::exit(2);
        }
    }
}
