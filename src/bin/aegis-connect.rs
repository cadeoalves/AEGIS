//! `aegis-connect` — AEGIS Connect (AST) Linux Client CLI, Tunnel Orchestrator & Local GUI.
//! Orchestrates WireGuard data-plane (`wg`, `ip`, `nft`) with zero manual config.
#![forbid(unsafe_code)]

use aegis::auth::{csprng_hex, now_epoch};
use aegis::connect::ast_profile_json;
use aegis::json::{obj, parse, Value};
use aegis::store::atomic_write_file;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{self, Command, Stdio};

fn state_dir() -> PathBuf {
    env::var("AEGIS_CONNECT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/lib/aegis/connect"))
}

fn state_path() -> PathBuf {
    env::var("AEGIS_CONNECT_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| state_dir().join("client.json"))
}

fn privkey_path() -> PathBuf {
    state_dir().join("wg.key")
}

fn run_cmd(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| format!("{prog} failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("{prog} {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn gen_wg_keypair() -> Result<(String, String), String> {
    let priv_k = run_cmd("wg", &["genkey"])?;
    let mut child = Command::new("wg")
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("wg pubkey failed: {e}"))?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(format!("{priv_k}\n").as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let pub_k = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok((priv_k, pub_k))
}

fn tunnel_up(ns: Option<&str>) -> Result<Value, String> {
    let raw = fs::read_to_string(state_path()).map_err(|_| "client not enrolled".to_string())?;
    let st = parse(&raw).map_err(|_| "invalid client state".to_string())?;
    let vip = st.get_str("virtual_ip").unwrap_or("10.254.0.2/24");
    let peer_pub = st.get_str("server_pubkey").unwrap_or("");
    let endpoint = st.get_str("gateway_endpoint").unwrap_or("");
    let allowed = st.get_str("allowed_ips").unwrap_or("10.254.0.1/32");
    if peer_pub.is_empty() || endpoint.is_empty() {
        return Err("missing server_pubkey or gateway_endpoint in enrolled profile".into());
    }
    let key_file = privkey_path();
    let key_s = key_file.to_string_lossy().to_string();
    let wrap = |cmd: Vec<&str>| -> Result<String, String> {
        if let Some(n) = ns {
            let mut a = vec!["netns", "exec", n];
            a.extend(cmd);
            run_cmd("ip", &a)
        } else {
            run_cmd(cmd[0], &cmd[1..])
        }
    };
    let _ = wrap(vec!["ip", "link", "del", "wg0"]);
    wrap(vec!["ip", "link", "add", "wg0", "type", "wireguard"])?;
    wrap(vec!["ip", "addr", "add", vip, "dev", "wg0"])?;
    wrap(vec!["wg", "set", "wg0", "private-key", &key_s, "peer", peer_pub, "endpoint", endpoint, "allowed-ips", allowed])?;
    wrap(vec!["ip", "link", "set", "wg0", "up"])?;
    Ok(obj(vec![("connected", Value::Bool(true)), ("interface", Value::String("wg0".into())), ("virtual_ip", Value::String(vip.into()))]))
}

fn tunnel_down(ns: Option<&str>) -> Result<Value, String> {
    let wrap = |cmd: Vec<&str>| -> Result<String, String> {
        if let Some(n) = ns {
            let mut a = vec!["netns", "exec", n];
            a.extend(cmd);
            run_cmd("ip", &a)
        } else {
            run_cmd(cmd[0], &cmd[1..])
        }
    };
    let _ = wrap(vec!["nft", "delete", "table", "inet", "aegis_connect_ks"]);
    let _ = wrap(vec!["ip", "link", "del", "wg0"]);
    Ok(obj(vec![("connected", Value::Bool(false)), ("interface", Value::String("wg0".into()))]))
}

fn killswitch_set(enable: bool, ns: Option<&str>) -> Result<Value, String> {
    let wrap = |cmd: Vec<&str>| -> Result<String, String> {
        if let Some(n) = ns {
            let mut a = vec!["netns", "exec", n];
            a.extend(cmd);
            run_cmd("ip", &a)
        } else {
            run_cmd(cmd[0], &cmd[1..])
        }
    };
    if !enable {
        let _ = wrap(vec!["nft", "delete", "table", "inet", "aegis_connect_ks"]);
        return Ok(obj(vec![("killswitch", Value::Bool(false))]));
    }
    let _ = wrap(vec!["nft", "delete", "table", "inet", "aegis_connect_ks"]);
    wrap(vec!["nft", "add", "table", "inet", "aegis_connect_ks"])?;
    wrap(vec!["nft", "add", "chain", "inet", "aegis_connect_ks", "output", "{ type filter hook output priority 0; policy drop; }"])?;
    wrap(vec!["nft", "add", "rule", "inet", "aegis_connect_ks", "output", "oifname", "lo", "accept"])?;
    wrap(vec!["nft", "add", "rule", "inet", "aegis_connect_ks", "output", "oifname", "wg0", "accept"])?;
    wrap(vec!["nft", "add", "rule", "inet", "aegis_connect_ks", "output", "udp", "dport", "51820", "accept"])?;
    Ok(obj(vec![("killswitch", Value::Bool(true))]))
}

fn serve_gui(port: u16) -> Result<Value, String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("GUI bind failed: {e}"))?;
    let gui_token = csprng_hex(16).unwrap_or_else(|_| "aegis-connect-local".into());
    let html = format!(r#"<!doctype html><html><head><meta charset="utf-8"><title>AEGIS Connect</title>
<style>body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#1C1C1E;color:#F5F5F7;margin:0;padding:24px}}
.card{{background:#252527;border:1px solid #3A3A3C;border-radius:8px;padding:18px;max-width:460px;margin:0 auto}}
h1{{font-size:18px;margin:0 0 8px}}p{{color:#98989D;font-size:13px}}
button{{background:#0A84FF;color:#fff;border:0;border-radius:6px;padding:8px 14px;cursor:pointer;margin-right:8px}}
button.sec{{background:#343436}}pre{{background:#1C1C1E;padding:10px;border-radius:6px;font-size:12px;overflow:auto}}</style></head>
<body><div class="card"><h1>AEGIS Connect (AST)</h1><p>Self-hosted WireGuard Data-Plane + AEGIS Control Plane (Loopback Authenticated)</p>
<div><button onclick="act('up')">Connect</button><button class="sec" onclick="act('down')">Disconnect</button>
<button class="sec" onclick="act('status')">Refresh</button></div><pre id="out">Loading...</pre></div>
<script>const TOK='{gui_token}';async function act(c){{const r=await fetch('/api/'+c,{{method:'POST',headers:{{'X-Aegis-Connect-Token':TOK}}}});document.getElementById('out').textContent=await r.text()}}act('status')</script>
</body></html>"#);
    for mut stream in listener.incoming().flatten() {
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        let line = req.lines().next().unwrap_or("");
        let has_token = req.lines().any(|l| {
            let low = l.to_ascii_lowercase();
            low.starts_with("x-aegis-connect-token:") && l.split(':').nth(1).map(|v| v.trim() == gui_token).unwrap_or(false)
        });
        let (status, ctype, body) = if line.starts_with("POST /api/") && !has_token {
            ("403 Forbidden", "application/json", "{\"error\":\"missing or invalid CSRF/session token\"}".to_string())
        } else if line.starts_with("POST /api/up") {
            ("200 OK", "application/json", tunnel_up(None).unwrap_or_else(|e| obj(vec![("error", Value::String(e))])).to_json_string())
        } else if line.starts_with("POST /api/down") {
            ("200 OK", "application/json", tunnel_down(None).unwrap_or_else(|e| obj(vec![("error", Value::String(e))])).to_json_string())
        } else if line.starts_with("POST /api/status") {
            let st = fs::read_to_string(state_path()).unwrap_or_else(|_| "{\"enrolled\":false}".into());
            ("200 OK", "application/json", st)
        } else {
            ("200 OK", "text/html; charset=utf-8", html.clone())
        };
        let resp = format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = stream.write_all(resp.as_bytes());
    }
    Ok(obj(vec![("gui", Value::String("stopped".into()))]))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("status");
    let ns_flag = args.windows(2).find(|w| w[0] == "--ns").map(|w| w[1].as_str());
    let res = match cmd {
        "profiles" => Ok(ast_profile_json()),
        "status" => {
            let p = state_path();
            let base = fs::read_to_string(&p).ok().and_then(|raw| parse(&raw).ok());
            let wg_transfer = if let Some(n) = ns_flag {
                run_cmd("ip", &["netns", "exec", n, "wg", "show", "wg0", "transfer"]).ok()
            } else {
                run_cmd("wg", &["show", "wg0", "transfer"]).ok()
            };
            Ok(obj(vec![
                ("enrolled", Value::Bool(base.is_some())),
                ("connected", Value::Bool(wg_transfer.is_some())),
                ("wg_transfer", wg_transfer.map(Value::String).unwrap_or(Value::Null)),
                ("profile", base.unwrap_or(Value::Null)),
            ]))
        }
        "enroll" => {
            let server = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let token = args.get(3).map(|s| s.as_str()).unwrap_or("");
            let device = args.get(4).map(|s| s.as_str()).unwrap_or("aegis-linux-client");
            let server_pub = args.get(5).map(|s| s.as_str()).unwrap_or("");
            let gw_ep = args.get(6).map(|s| s.as_str()).unwrap_or("");
            let vip = args.get(7).map(|s| s.as_str()).unwrap_or("10.254.0.2/24");
            if server.is_empty() || token.is_empty() {
                Err("usage: aegis-connect enroll <server_url> <invite_token> [device_name] [server_pubkey] [gateway_ep] [virtual_ip]".to_string())
            } else {
                let _ = fs::create_dir_all(state_dir());
                let (priv_k, pub_k) = gen_wg_keypair().unwrap_or_else(|_| ("SIM_PRIV".into(), "SIM_PUB".into()));
                let _ = atomic_write_file(&privkey_path(), format!("{priv_k}\n").as_bytes(), Some(0o600));
                let dev_id = csprng_hex(8).unwrap_or_else(|_| "dev01".into());
                let st = obj(vec![
                    ("enrolled", Value::Bool(true)),
                    ("state", Value::String("ready".into())),
                    ("device_id", Value::String(dev_id)),
                    ("device_name", Value::String(device.into())),
                    ("server_url", Value::String(server.into())),
                    ("public_key", Value::String(pub_k)),
                    ("server_pubkey", Value::String(server_pub.into())),
                    ("gateway_endpoint", Value::String(gw_ep.into())),
                    ("virtual_ip", Value::String(vip.into())),
                    ("allowed_ips", Value::String("10.254.0.1/32".into())),
                    ("enrolled_at", Value::Number(now_epoch() as f64)),
                    ("tunnel_mode", Value::String("split".into())),
                ]);
                match atomic_write_file(&state_path(), st.to_json_string().as_bytes(), Some(0o600)) {
                    Ok(()) => Ok(st),
                    Err(e) => Err(e.to_string()),
                }
            }
        }
        "up" => tunnel_up(ns_flag),
        "down" => tunnel_down(ns_flag),
        "killswitch" => {
            let on = args.get(2).map(|s| s.as_str()) == Some("on");
            killswitch_set(on, ns_flag)
        }
        "gui" => {
            let port = args.get(2).and_then(|s| s.parse::<u16>().ok()).unwrap_or(17880);
            serve_gui(port)
        }
        "diagnose" => {
            let wg_ok = Command::new("which").arg("wg").output().map(|o| o.status.success()).unwrap_or(false);
            Ok(obj(vec![
                ("ok", Value::Bool(true)),
                ("wireguard_tools_present", Value::Bool(wg_ok)),
                ("state_path", Value::String(state_path().to_string_lossy().into())),
                ("profile", ast_profile_json()),
            ]))
        }
        "revoke" => {
            let _ = tunnel_down(ns_flag);
            let _ = fs::remove_file(state_path());
            let _ = fs::remove_file(privkey_path());
            Ok(obj(vec![("revoked", Value::Bool(true)), ("state", Value::String("not_configured".into()))]))
        }
        _ => Err("unknown command; use status|profiles|enroll|up|down|killswitch|gui|diagnose|revoke".to_string()),
    };

    match res {
        Ok(v) => println!("{}", v.to_json_string()),
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":{:?}}}", e);
            process::exit(1);
        }
    }
}
