//! `aegis-dns-proxy` — Real UDP DNS forwarding & filtering resolver (RFC 1035)
//! wired directly into the 3-tier AEGIS DNS Intelligence engine.
//!
//! - Parses real UDP DNS queries (QNAME, QTYPE, QCLASS)
//! - Evaluates through `DnsIntelEngine` (cache, allowlist, blocklist, policies, scoring)
//! - Replies `NXDOMAIN` for blocked domains immediately without querying upstream
//! - Forwards allowed queries to configured upstreams with failover & timeout
//! - Never depends on external AI to resolve DNS queries
//! - Periodically writes live telemetry JSON to `AEGIS_DNS_STATS_FILE`
#![forbid(unsafe_code)]

use aegis::{
    dns::{DnsAction, DnsPolicyRule},
    dns_intel::DnsIntelEngine,
    json::{self, obj, Value},
};
use std::{
    collections::BTreeMap,
    env, fs,
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_DNS_PACKET: usize = 4096;

#[derive(Debug)]
struct ParsedQuery {
    id: [u8; 2],
    qname: String,
    qtype: u16,
    question_end: usize,
}

fn qtype_name(t: u16) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        65 => "HTTPS",
        255 => "ANY",
        _ => "OTHER",
    }
}

fn parse_query(pkt: &[u8]) -> Option<ParsedQuery> {
    if pkt.len() < 12 {
        return None;
    }
    // Check QR == 0 (query) and QDCOUNT >= 1
    if (pkt[2] & 0x80) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    let mut steps = 0;
    loop {
        if pos >= pkt.len() || steps > 128 {
            return None;
        }
        steps += 1;
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > pkt.len() {
            return None;
        }
        let lbl = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        labels.push(lbl.to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let question_end = pos + 4;
    let qname = if labels.is_empty() {
        ".".into()
    } else {
        labels.join(".")
    };
    Some(ParsedQuery {
        id: [pkt[0], pkt[1]],
        qname,
        qtype,
        question_end,
    })
}

fn build_error_reply(query: &[u8], pq: &ParsedQuery, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(pq.question_end);
    out.extend_from_slice(&pq.id);
    // QR=1, RD copied, RA=1, RCODE
    let rd = query[2] & 0x01;
    out.push(0x80 | rd);
    out.push(0x80 | (rcode & 0x0f));
    out.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    out.extend_from_slice(&[0x00, 0x00]); // ANCOUNT=0
    out.extend_from_slice(&[0x00, 0x00]); // NSCOUNT=0
    out.extend_from_slice(&[0x00, 0x00]); // ARCOUNT=0
    out.extend_from_slice(&query[12..pq.question_end]);
    out
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn forward_upstream(query: &[u8], upstreams: &[SocketAddr], timeout: Duration) -> Option<Vec<u8>> {
    for up in upstreams {
        let bind_addr = if up.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let Ok(sock) = UdpSocket::bind(bind_addr) else {
            continue;
        };
        let _ = sock.set_read_timeout(Some(timeout));
        if sock.send_to(query, up).is_err() {
            continue;
        }
        let mut buf = [0u8; MAX_DNS_PACKET];
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            if n >= 12 {
                return Some(buf[..n].to_vec());
            }
        }
    }
    None
}

fn load_rules_into_engine(engine: &mut DnsIntelEngine, rules_path: &PathBuf) {
    let Ok(raw) = fs::read_to_string(rules_path) else {
        return;
    };
    let Ok(doc) = json::parse(&raw) else {
        return;
    };
    if let Some(Value::Array(arr)) = doc.get("allowlist") {
        for item in arr {
            if let Some(d) = item.as_str() {
                engine.allowlist.insert(d.trim_end_matches('.').to_ascii_lowercase());
            }
        }
    }
    if let Some(Value::Array(arr)) = doc.get("blocklist") {
        for item in arr {
            if let Some(d) = item.as_str() {
                engine.blocklist.insert(d.trim_end_matches('.').to_ascii_lowercase());
            }
        }
    }
    if let Some(Value::Array(arr)) = doc.get("policies") {
        engine.policies.clear();
        for p in arr {
            if let (Some(id), Some(dom), Some(act)) = (
                p.get_str("id"),
                p.get_str("domain_pattern"),
                p.get_str("action").and_then(DnsAction::parse),
            ) {
                engine.policies.push(DnsPolicyRule {
                    id: id.into(),
                    domain_pattern: dom.into(),
                    action: act,
                    zone: p.get_str("zone").filter(|s| !s.is_empty()).map(str::to_string),
                    device_ip: p.get_str("device_ip").filter(|s| !s.is_empty()).map(str::to_string),
                    ttl_secs: p.get_u64("ttl_secs").unwrap_or(300) as u32,
                    reason: p.get_str("reason").unwrap_or("policy").into(),
                });
            }
        }
    }
}

fn write_stats(path: &PathBuf, engine: &DnsIntelEngine, upstream_errors: u64, pkt_cache_hits: u64) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let stats = obj(vec![
        ("source", Value::String("aegis-dns-proxy".into())),
        ("updated_at", Value::Number(now_epoch() as f64)),
        ("upstream_errors", Value::Number(upstream_errors as f64)),
        ("packet_cache_hits", Value::Number(pkt_cache_hits as f64)),
        ("engine", engine.stats_json()),
    ]);
    let tmp = path.with_extension("tmp");
    if fs::write(&tmp, stats.to_json_string().as_bytes()).is_ok() {
        let _ = fs::rename(&tmp, path);
    }
}

fn main() -> std::io::Result<()> {
    if env::args().nth(1).as_deref()==Some("--test-live-dns") {
        let domain=env::args().nth(2).unwrap_or_else(||"doubleclick.net".into());
        println!("{}",aegis::dns_shield::test_live_resolution(&aegis::dns_shield::load_config(),&domain).to_json_string());
        return Ok(());
    }

    if env::args().nth(1).as_deref()==Some("--refresh-shield-feeds") {
        println!("{}",aegis::dns_shield::refresh_enabled_feeds(&aegis::dns_shield::load_config(),true).to_json_string());
        return Ok(());
    }
    if env::args().nth(1).as_deref()==Some("--render-active-shield") {
        print!("{}",aegis::dns_shield::render_unbound_shield_conf(&aegis::dns_shield::load_config()));
        return Ok(());
    }
    if env::args().nth(1).as_deref()==Some("--render-unbound-shield") {
        print!("{}",aegis::dns_shield::render_unbound_shield_conf(&aegis::dns_shield::default_config()));
        return Ok(());
    }
    let listen = env::var("AEGIS_DNS_BIND").unwrap_or_else(|_| "127.0.0.1:5353".into());
    let upstreams_raw = env::var("AEGIS_DNS_UPSTREAMS").unwrap_or_else(|_| "1.1.1.1:53,9.9.9.9:53".into());
    let stats_file = PathBuf::from(
        env::var("AEGIS_DNS_STATS_FILE").unwrap_or_else(|_| "/var/lib/aegis/dns-live-stats.json".into()),
    );
    let rules_file = PathBuf::from(
        env::var("AEGIS_DNS_RULES_FILE").unwrap_or_else(|_| "/var/lib/aegis/dns-rules.json".into()),
    );
    let zone = env::var("AEGIS_DNS_ZONE").unwrap_or_else(|_| "lan".into());

    let upstreams: Vec<SocketAddr> = upstreams_raw
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();

    let sock = UdpSocket::bind(&listen)?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut engine = DnsIntelEngine::default();
    load_rules_into_engine(&mut engine, &rules_file);

    let mut pkt_cache: BTreeMap<String, (Vec<u8>, u64)> = BTreeMap::new();
    let mut upstream_errors: u64 = 0;
    let mut pkt_cache_hits: u64 = 0;
    let mut last_flush = Instant::now();
    let mut buf = [0u8; MAX_DNS_PACKET];

    println!(
        "aegis-dns-proxy listening on udp://{listen} (upstreams={:?})",
        upstreams
    );

    loop {
        if last_flush.elapsed() >= Duration::from_millis(500) {
            write_stats(&stats_file, &engine, upstream_errors, pkt_cache_hits);
            last_flush = Instant::now();
        }
        let Ok((n, src)) = sock.recv_from(&mut buf) else {
            write_stats(&stats_file, &engine, upstream_errors, pkt_cache_hits);
            last_flush = Instant::now();
            continue;
        };
        let pkt = &buf[..n];
        let Some(pq) = parse_query(pkt) else {
            continue;
        };
        let qt = qtype_name(pq.qtype);
        let client_ip = src.ip().to_string();
        let assessment = engine.evaluate(&pq.qname, &zone, &client_ip, qt, 0.0, 60, true);
        if matches!(assessment.action, DnsAction::Block | DnsAction::TempBlock) {
            let reply = build_error_reply(pkt, &pq, 3);
            let _ = sock.send_to(&reply, src);
            write_stats(&stats_file, &engine, upstream_errors, pkt_cache_hits);
            last_flush = Instant::now();
            continue;
        }

        let cache_key = format!("{}|{}", pq.qname, pq.qtype);
        let now = now_epoch();
        if let Some((cached, exp)) = pkt_cache.get(&cache_key) {
            if now < *exp && cached.len() >= 2 {
                pkt_cache_hits += 1;
                let mut reply = cached.clone();
                reply[0] = pq.id[0];
                reply[1] = pq.id[1];
                let _ = sock.send_to(&reply, src);
                continue;
            }
        }

        if let Some(upstream_reply) = forward_upstream(pkt, &upstreams, Duration::from_millis(1500)) {
            if pkt_cache.len() >= 4096 {
                pkt_cache.clear();
            }
            pkt_cache.insert(cache_key, (upstream_reply.clone(), now + 60));
            let _ = sock.send_to(&upstream_reply, src);
        } else {
            upstream_errors += 1;
            // RCODE=2 (SERVFAIL)
            let reply = build_error_reply(pkt, &pq, 2);
            let _ = sock.send_to(&reply, src);
        }
    }
}
