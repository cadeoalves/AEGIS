//! `aegis-dns-bench` — Real latency & labeled-dataset evaluation for DNS Intelligence.
#![forbid(unsafe_code)]

use aegis::dns_intel::run_evaluation_and_benchmark;
use std::env;

fn main() {
    let iters: usize = env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5000);
    let report = run_evaluation_and_benchmark(iters);
    println!("{}", report.to_json_string());
}
