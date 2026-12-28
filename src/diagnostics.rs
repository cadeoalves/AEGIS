//! AEGIS Network Diagnostics & Native Daemon Validator Suite — Phase 17.6 (`v0.6.0-beta.1`).
//! Strictly NO arbitrary shell execution: uses fixed `Command::new` argument arrays,
//! strict input validation, bounded counts/timeouts, and interface allowlists.
#![forbid(unsafe_code)]

use crate::json::{obj, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

pub fn validate_host_or_ip(input: &str) -> Result<String, String> {
    let s = input.trim();
    if s.is_empty() || s.len() > 253 {
        return Err("Host/IP must be 1..=253 characters".into());
    }
    if s.starts_with('-') || s.contains("..") {
        return Err("Invalid host/IP format".into());
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c)) {
        return Err("Forbidden characters in host/IP".into());
    }
    Ok(s.to_string())
}

pub fn validate_iface(name: &str) -> Result<String, String> {
    let s = name.trim();
    if s.is_empty() || s.len() > 16 {
        return Err("Invalid interface name".into());
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        return Err("Forbidden characters in interface name".into());
    }
    if !Path::new("/sys/class/net").join(s).exists() {
        return Err(format!("Interface '{s}' does not exist on this host"));
    }
    Ok(s.to_string())
}

pub fn list_interfaces() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            if let Some(n) = e.file_name().to_str() {
                out.push(n.to_string());
            }
        }
    }
    out.sort();
    out
}

fn resolve_bin(bin: &str) -> String {
    if !bin.contains('/') {
        for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            let p = Path::new(dir).join(bin);
            if p.exists() {
                return p.display().to_string();
            }
        }
    }
    bin.to_string()
}

fn cmd_out(bin: &str, args: &[&str]) -> (bool, String) {
    let resolved = resolve_bin(bin);
    match Command::new(&resolved).args(args).output() {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            let stderr = String::from_utf8_lossy(&o.stderr);
            let combined = if stdout.trim().is_empty() {
                stderr.trim().to_string()
            } else if stderr.trim().is_empty() {
                stdout.trim().to_string()
            } else {
                format!("{}\n{}", stdout.trim(), stderr.trim())
            };
            (o.status.success(), combined)
        }
        Err(e) => (false, format!("{bin} unavailable: {e}")),
    }
}

pub fn run_ping(target: &str, count: u32, ipv6: bool) -> Result<Value, String> {
    let host = validate_host_or_ip(target)?;
    let cnt = count.clamp(1, 4).to_string();
    let mut args = vec!["-n", "-c", cnt.as_str(), "-W", "2"];
    if ipv6 { args.insert(0, "-6"); } else { args.insert(0, "-4"); }
    args.push(host.as_str());
    let (ok, output) = cmd_out("ping", &args);
    Ok(obj(vec![
        ("tool", Value::String("ping".into())),
        ("target", Value::String(host)),
        ("ipv6", Value::Bool(ipv6)),
        ("ok", Value::Bool(ok)),
        ("output", Value::String(output)),
    ]))
}

pub fn run_dig(domain: &str, rtype: &str, server: Option<&str>, dnssec: bool) -> Result<Value, String> {
    let dom = validate_host_or_ip(domain)?;
    let rt = match rtype.trim().to_ascii_uppercase().as_str() {
        "A" | "AAAA" | "MX" | "TXT" | "PTR" | "NS" | "CNAME" | "SOA" | "SRV" | "CAA" => rtype.trim().to_ascii_uppercase(),
        _ => return Err("Unsupported DNS record type".into()),
    };
    let mut args = vec!["+time=2", "+tries=1", "+noall", "+answer", "+comments", "+stats"];
    if dnssec { args.push("+dnssec"); }
    let explicit_srv = server.filter(|x| !x.trim().is_empty());
    let srv_arg = if let Some(s) = explicit_srv {
        Some(format!("@{}", validate_host_or_ip(s)?))
    } else { None };
    if let Some(ref sa) = srv_arg { args.push(sa.as_str()); }
    args.push(dom.as_str());
    args.push(rt.as_str());
    let (mut ok, mut output) = cmd_out("dig", &args);
    let mut server_used = explicit_srv.unwrap_or("system-default").to_string();
    if !ok && explicit_srv.is_none() {
        let mut fb_args = vec!["+time=2", "+tries=1", "+noall", "+answer", "+comments", "+stats"];
        if dnssec { fb_args.push("+dnssec"); }
        fb_args.push("@127.0.0.1");
        fb_args.push(dom.as_str());
        fb_args.push(rt.as_str());
        let (fb_ok, fb_out) = cmd_out("dig", &fb_args);
        if fb_ok || !fb_out.is_empty() {
            ok = fb_ok;
            output = format!("[fallback @127.0.0.1]\n{fb_out}");
            server_used = "127.0.0.1 (local fallback)".into();
        }
    }
    Ok(obj(vec![
        ("tool", Value::String("dig".into())),
        ("domain", Value::String(dom)),
        ("type", Value::String(rt)),
        ("server", Value::String(server_used)),
        ("dnssec", Value::Bool(dnssec)),
        ("ok", Value::Bool(ok)),
        ("output", Value::String(output)),
    ]))
}

pub fn run_tcp_check(target: &str, port: u16) -> Result<Value, String> {
    let host = validate_host_or_ip(target)?;
    if port == 0 {
        return Err("Port must be 1..=65535".into());
    }
    use std::net::ToSocketAddrs;
    let t0 = std::time::Instant::now();
    let addrs: Vec<std::net::SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("address resolution failed: {e}"))?
        .collect();
    let Some(addr) = addrs.first() else {
        return Err("no resolved socket address".into());
    };
    let res = std::net::TcpStream::connect_timeout(addr, std::time::Duration::from_secs(2));
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    match res {
        Ok(_) => Ok(obj(vec![
            ("tool", Value::String("tcp_check".into())),
            ("target", Value::String(host)),
            ("resolved", Value::String(addr.to_string())),
            ("port", Value::Number(port as f64)),
            ("ok", Value::Bool(true)),
            ("latency_ms", Value::Number(elapsed_ms as f64)),
            ("output", Value::String(format!("TCP connect to {addr} succeeded in {elapsed_ms} ms"))),
        ])),
        Err(e) => Ok(obj(vec![
            ("tool", Value::String("tcp_check".into())),
            ("target", Value::String(host)),
            ("resolved", Value::String(addr.to_string())),
            ("port", Value::Number(port as f64)),
            ("ok", Value::Bool(false)),
            ("latency_ms", Value::Number(elapsed_ms as f64)),
            ("output", Value::String(format!("TCP connect to {addr} failed ({elapsed_ms} ms): {e}"))),
        ])),
    }
}

pub fn run_route_get(target: &str) -> Result<Value, String> {
    let host = validate_host_or_ip(target)?;
    let (ok, output) = cmd_out("ip", &["route", "get", host.as_str()]);
    Ok(obj(vec![
        ("tool", Value::String("ip route get".into())),
        ("target", Value::String(host)),
        ("ok", Value::Bool(ok)),
        ("output", Value::String(output)),
    ]))
}

pub fn run_bounded_capture(iface: &str, count: u32, proto: Option<&str>, port: Option<u16>) -> Result<Value, String> {
    let ifn = validate_iface(iface)?;
    let cnt = count.clamp(1, 50).to_string();
    let args = vec!["-nn", "-l", "-i", ifn.as_str(), "-c", cnt.as_str(), "-s", "128"];
    let mut expr = String::new();
    if let Some(p) = proto.filter(|x| !x.trim().is_empty()) {
        match p.trim().to_ascii_lowercase().as_str() {
            "tcp" | "udp" | "icmp" | "icmp6" | "arp" => expr.push_str(&p.trim().to_ascii_lowercase()),
            _ => return Err("Unsupported capture protocol filter".into()),
        }
    }
    let port_tok;
    if let Some(pt) = port {
        if pt == 0 { return Err("Invalid port".into()); }
        port_tok = format!("port {pt}");
        if !expr.is_empty() { expr.push_str(" and "); }
        expr.push_str(&port_tok);
    }
    let timeout_args: Vec<String> = {
        let mut v = vec!["5".to_string(), "tcpdump".to_string()];
        for a in &args { v.push((*a).to_string()); }
        if !expr.is_empty() {
            for tok in expr.split_whitespace() { v.push(tok.to_string()); }
        }
        v
    };
    let refs: Vec<&str> = timeout_args.iter().map(|s| s.as_str()).collect();
    let (ok, output) = cmd_out("timeout", &refs);
    Ok(obj(vec![
        ("tool", Value::String("tcpdump".into())),
        ("interface", Value::String(ifn)),
        ("max_packets", Value::Number(count.clamp(1, 50) as f64)),
        ("filter", Value::String(expr)),
        ("ok", Value::Bool(ok)),
        ("output", Value::String(output)),
    ]))
}

pub fn run_native_validators() -> Value {
    let mut rows = Vec::new();
    // 1. Nginx: copy nginx.conf to private /tmp rewriting pid directive (keeps ProtectSystem=strict!)
    let ngx_installed = Path::new("/usr/sbin/nginx").exists() || Command::new("which").arg("nginx").output().map(|o| o.status.success()).unwrap_or(false);
    if ngx_installed {
        let tmp_cfg = Path::new("/tmp/aegis_nginx_val.conf");
        let (ok, out) = if let Ok(raw) = fs::read_to_string("/etc/nginx/nginx.conf") {
            let patched = raw
                .lines()
                .map(|ln| {
                    let t = ln.trim_start();
                    if t.starts_with("pid ") && t.ends_with(';') {
                        "pid /tmp/aegis_nginx_val.pid;".to_string()
                    } else if t.starts_with("error_log ") && t.ends_with(';') {
                        "error_log /tmp/aegis_nginx_val_err.log;".to_string()
                    } else if t.starts_with("access_log ") && t.ends_with(';') {
                        "access_log /tmp/aegis_nginx_val_acc.log;".to_string()
                    } else {
                        ln.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            let _ = fs::write(tmp_cfg, &patched);
            // Copy sites-enabled to private /tmp rewriting privileged :80/:443 to :18080/:18443
            // so syntax + TLS cert load validate cleanly WITHOUT granting CAP_NET_BIND_SERVICE.
            let sites_tmp = Path::new("/tmp/aegis_nginx_sites");
            let _ = fs::remove_dir_all(sites_tmp);
            let _ = fs::create_dir_all(sites_tmp);
            if let Ok(rd) = fs::read_dir("/etc/nginx/sites-enabled") {
                for e in rd.flatten() {
                    if let Ok(sc) = fs::read_to_string(e.path()) {
                        let sc2 = sc
                            .replace(":80;", ":18080;")
                            .replace(":443 ssl;", ":18443 ssl;")
                            .replace("listen 80;", "listen 18080;")
                            .replace("listen 443 ssl;", "listen 18443 ssl;");
                        let _ = fs::write(sites_tmp.join(e.file_name()), sc2);
                    }
                }
            }
            let patched2 = patched.replace("/etc/nginx/sites-enabled/*", "/tmp/aegis_nginx_sites/*");
            let _ = fs::write(tmp_cfg, patched2);
            let (ok, out) = cmd_out("nginx", &["-t", "-e", "/dev/stderr", "-c", "/tmp/aegis_nginx_val.conf"]);
            let _ = fs::remove_dir_all(sites_tmp);
            let _ = fs::remove_file(tmp_cfg);
            let _ = fs::remove_file("/tmp/aegis_nginx_val.pid");
            let _ = fs::remove_file("/tmp/aegis_nginx_val_err.log");
            let _ = fs::remove_file("/tmp/aegis_nginx_val_acc.log");
            (ok, format!("[syntax_only_unprivileged: ports mapped 80->18080, 443->18443] {out}"))
        } else {
            cmd_out("nginx", &["-t"])
        };
        rows.push(obj(vec![("service", Value::String("nginx".into())), ("installed", Value::Bool(true)), ("valid", Value::Bool(ok)), ("output", Value::String(out.chars().take(600).collect()))]));
    }
    // 2. Suricata: use private writable -l /tmp and local rules file if present (keeps ProtectSystem=strict!)
    let sur_installed = Path::new("/usr/bin/suricata").exists() || Command::new("which").arg("suricata").output().map(|o| o.status.success()).unwrap_or(false);
    if sur_installed {
        let (ok, out) = if Path::new("/var/lib/suricata/rules/aegis-local.rules").exists() {
            cmd_out("suricata", &["-T", "-l", "/tmp", "-c", "/etc/suricata/suricata.yaml", "-S", "/var/lib/suricata/rules/aegis-local.rules"])
        } else {
            cmd_out("suricata", &["-T", "-l", "/tmp", "-c", "/etc/suricata/suricata.yaml"])
        };
        rows.push(obj(vec![("service", Value::String("suricata".into())), ("installed", Value::Bool(true)), ("valid", Value::Bool(ok)), ("output", Value::String(out.chars().take(600).collect()))]));
    }
    // 3. Remaining native validators
    let checks: &[(&str, &str, &[&str])] = &[
        ("dnsmasq", "dnsmasq", &["--test"]),
        ("unbound", "unbound-checkconf", &[]),
        ("haproxy", "haproxy", &["-c", "-f", "/etc/haproxy/haproxy.cfg"]),
        ("kea-dhcp4", "kea-dhcp4", &["-t", "/etc/kea/kea-dhcp4.conf"]),
        ("radvd", "radvd", &["-c", "-C", "/etc/radvd.conf"]),
    ];
    for (name, bin, args) in checks {
        let full_bin = if Path::new(&format!("/usr/sbin/{bin}")).exists() {
            format!("/usr/sbin/{bin}")
        } else if Command::new("which").arg(bin).output().map(|o| o.status.success()).unwrap_or(false) {
            (*bin).to_string()
        } else {
            rows.push(obj(vec![("service", Value::String((*name).into())), ("installed", Value::Bool(false)), ("valid", Value::Null), ("output", Value::String("Binary not installed".into()))]));
            continue;
        };
        let (ok, out) = cmd_out(&full_bin, args);
        rows.push(obj(vec![("service", Value::String((*name).into())), ("installed", Value::Bool(true)), ("valid", Value::Bool(ok)), ("output", Value::String(out.chars().take(600).collect()))]));
    }
    obj(vec![("validators", Value::Array(rows))])
}

pub const CAPTURES_DIR: &str = "/var/lib/aegis/captures";

pub fn validate_pcap_name(name: &str) -> Result<String, String> {
    let s = name.trim();
    if s.is_empty() || s.len() > 80 || s.contains('/') || s.contains("..") {
        return Err("Invalid capture filename".into());
    }
    if !s.ends_with(".pcap") || !s.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        return Err("Forbidden characters in capture filename".into());
    }
    Ok(s.to_string())
}

pub fn run_pcap_capture(iface: &str, count: u32, proto: Option<&str>, port: Option<u16>) -> Result<Value, String> {
    let ifn = validate_iface(iface)?;
    let cnt = count.clamp(1, 50).to_string();
    fs::create_dir_all(CAPTURES_DIR).map_err(|e| format!("captures dir failed: {e}"))?;
    let ts = crate::auth::now_epoch();
    let rnd = crate::omnidefense::csprng_hex(4).unwrap_or_else(|_| "0000".into());
    let fname = format!("cap-{ts}-{rnd}.pcap");
    let full = Path::new(CAPTURES_DIR).join(&fname);
    let full_str = full.display().to_string();

    let mut expr = String::new();
    if let Some(p) = proto.filter(|x| !x.trim().is_empty()) {
        match p.trim().to_ascii_lowercase().as_str() {
            "tcp" | "udp" | "icmp" | "icmp6" | "arp" => expr.push_str(&p.trim().to_ascii_lowercase()),
            _ => return Err("Unsupported capture protocol filter".into()),
        }
    }
    if let Some(pt) = port {
        if pt == 0 { return Err("Invalid port".into()); }
        if !expr.is_empty() { expr.push_str(" and "); }
        expr.push_str(&format!("port {pt}"));
    }
    let mut args = vec!["5".to_string(), "tcpdump".to_string(), "-Z".to_string(), "root".to_string(), "-nn".to_string(), "-i".to_string(), ifn.clone(), "-c".to_string(), cnt, "-s".to_string(), "128".to_string(), "-w".to_string(), full_str.clone()];
    for tok in expr.split_whitespace() { args.push(tok.to_string()); }
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let (_ok, output) = cmd_out("timeout", &refs);
    let size = fs::metadata(&full).map(|m| m.len()).unwrap_or(0);
    // Keep newest 20 captures (automatic expiration / bounded disk usage)
    if let Ok(rd) = fs::read_dir(CAPTURES_DIR) {
        let mut files: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().and_then(|x| x.to_str()) == Some("pcap")).collect();
        files.sort();
        if files.len() > 20 {
            for old in &files[..files.len() - 20] { let _ = fs::remove_file(old); }
        }
    }
    Ok(obj(vec![
        ("file", Value::String(fname)),
        ("size_bytes", Value::Number(size as f64)),
        ("interface", Value::String(ifn)),
        ("output", Value::String(output)),
    ]))
}

pub fn list_captures_json() -> Value {
    let mut items = Vec::new();
    if let Ok(rd) = fs::read_dir(CAPTURES_DIR) {
        let mut paths: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().and_then(|x| x.to_str()) == Some("pcap")).collect();
        paths.sort();
        paths.reverse();
        for p in paths {
            let name = p.file_name().and_then(|x| x.to_str()).unwrap_or("").to_string();
            let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            items.push(obj(vec![("name", Value::String(name)), ("size_bytes", Value::Number(size as f64))]));
        }
    }
    obj(vec![("captures", Value::Array(items))])
}

pub fn overview_json() -> Value {
    let (_, neigh) = cmd_out("ip", &["neigh", "show"]);
    let (_, routes4) = cmd_out("ip", &["route", "show"]);
    let (_, routes6) = cmd_out("ip", &["-6", "route", "show"]);
    let (_, links) = cmd_out("ip", &["-s", "-brief", "link"]);
    let (_, sockets) = cmd_out("ss", &["-tulpn"]);
    let conntrack_count = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let tools: Vec<Value> = ["ping", "dig", "tcpdump", "iperf3", "ip", "ss", "nft", "wg", "swanctl", "traceroute", "mtr", "ethtool"]
        .iter()
        .map(|t| {
            let ok = Command::new("which").arg(t).output().map(|o| o.status.success()).unwrap_or(false)
                || Path::new(&format!("/usr/sbin/{t}")).exists();
            obj(vec![("tool", Value::String((*t).into())), ("installed", Value::Bool(ok))])
        })
        .collect();
    let ifaces: Vec<Value> = list_interfaces().into_iter().map(Value::String).collect();
    obj(vec![
        ("interfaces", Value::Array(ifaces)),
        ("tools", Value::Array(tools)),
        ("conntrack_count", conntrack_count.map(|n| Value::Number(n as f64)).unwrap_or(Value::Null)),
        ("neighbors", Value::String(neigh)),
        ("routes_v4", Value::String(routes4)),
        ("routes_v6", Value::String(routes6)),
        ("links", Value::String(links)),
        ("sockets", Value::String(sockets)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_diagnostic_inputs_against_injection() {
        assert!(validate_host_or_ip("10.120.1.104").is_ok());
        assert!(validate_host_or_ip("example.com").is_ok());
        assert!(validate_host_or_ip("1.1.1.1;id").is_err());
        assert!(validate_host_or_ip("-c").is_err());
        assert!(validate_host_or_ip("a..b").is_err());
        assert!(run_dig("example.com", "BADTYPE", None, false).is_err());
        assert!(run_bounded_capture("lo;rm", 5, None, None).is_err());
        assert!(run_bounded_capture("lo", 5, Some("icmp;id"), None).is_err());
    }
}
