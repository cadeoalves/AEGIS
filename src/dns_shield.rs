//! AEGIS DNS Shield — Native DNS Security Engine (Phase 17.6.3)
//!
//! Integrates deterministic category filtering, administrator allowlist/blocklist,
//! SSRF-safe filter list ingestion, precedence-ordered domain testing, live
//! journal/dnsmasq query stats, and transactional dnsmasq config rendering.
//! Zero external AI required in the critical DNS path. Pure safe Rust.

use crate::auth::now_epoch;
use crate::json::{obj, parse, Value};
use crate::store::atomic_write_file;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const DNS_SHIELD_DIR: &str = "/var/lib/aegis/dns_shield";
const CFG_FILE: &str = "/var/lib/aegis/dns_shield/config.json";
pub const AI_MODE_FILE: &str = "/var/lib/aegis/dns_shield/ai-mode.json";
pub const AI_STATE_FILE: &str = "/var/lib/aegis/dns_shield/ai-observation.json";
pub const UNBOUND_SHIELD_CONF: &str = "/etc/unbound/unbound.conf.d/aegis-dns-shield.conf";
pub const DNSMASQ_SHIELD_CONF: &str = "/etc/dnsmasq.d/aegis-dns-shield.conf";

pub const CATEGORIES: &[(&str, &str, &str)] = &[
    ("ads", "Advertising", "Ad networks, banner & pop-up domains"),
    ("tracking", "Anti-Tracking", "Analytics, telemetry & tracking pixels"),
    ("malware", "Malware & C2", "Malware distribution, botnets & C2 indicators"),
    ("phishing", "Phishing", "Credential harvesting & fake brand domains"),
    ("cryptomining", "Cryptomining", "Browser & pool cryptomining infrastructure"),
    ("tunnels", "Tunnel & Proxy", "Unauthorized tunneling & proxy endpoints"),
    ("adult", "Adult Content", "Adult content categories (optional)"),
    ("gambling", "Gambling", "Gambling & betting domains (optional)"),
    ("social", "Social Networks", "Social media platforms (optional)"),
];

/// Curated minimal deterministic seed indicators (synthetic + well-known category test fixtures).
/// Production lists can be imported via Filter List Manager with SSRF protection.
pub fn category_seed_domains(cat: &str) -> &'static [&'static str] {
    match cat {
        "ads" => &["ads.aegis-test.invalid", "ads-test.aegis.lab", "doubleclick-test.aegis.lab", "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com", "adnxs.com", "adsrvr.org", "ads.pubmatic.com", "rubiconproject.com", "criteo.com"],
        "tracking" => &["tracker-test.aegis.lab", "telemetry-test.aegis.lab", "pixel.aegis-test.invalid", "scorecardresearch.com", "quantserve.com", "demdex.net", "imrworldwide.com", "analytics.google.com", "google-analytics.com", "hotjar.io"],
        "malware" => &["malware-test.aegis.lab", "c2-test.aegis.lab"],
        "phishing" => &["phishing-test.aegis.lab"],
        "cryptomining" => &["miner-test.aegis.lab"],
        // Apple's documented network-filtering policy: return a negative DNS answer only when the tunnels category is enabled.
        "tunnels" => &["tunnel-test.aegis.lab", "ngrok-test.aegis.lab", "mask.icloud.com", "mask-h2.icloud.com"],
        "adult" => &["adult-test.aegis.lab"],
        "gambling" => &["gambling-test.aegis.lab"],
        "social" => &["social-test.aegis.lab"],
        _ => &[],
    }
}

pub fn upstream_profiles() -> Vec<Value> {
    vec![
        obj(vec![("id", Value::String("cloudflare".into())), ("name", Value::String("Cloudflare Standard".into())), ("servers", Value::String("1.1.1.1,1.0.0.1".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("cloudflare_malware".into())), ("name", Value::String("Cloudflare Malware Blocking".into())), ("servers", Value::String("1.1.1.2,1.0.0.2".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("cloudflare_family".into())), ("name", Value::String("Cloudflare Family".into())), ("servers", Value::String("1.1.1.3,1.0.0.3".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("quad9".into())), ("name", Value::String("Quad9 Threat Blocking".into())), ("servers", Value::String("9.9.9.9,149.112.112.112".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("google".into())), ("name", Value::String("Google Public DNS".into())), ("servers", Value::String("8.8.8.8,8.8.4.4".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("adguard".into())), ("name", Value::String("AdGuard DNS".into())), ("servers", Value::String("94.140.14.14,94.140.15.15".into())), ("dot", Value::Bool(true)), ("dnssec", Value::Bool(true))]),
        obj(vec![("id", Value::String("opendns".into())), ("name", Value::String("OpenDNS".into())), ("servers", Value::String("208.67.222.222,208.67.220.220".into())), ("dot", Value::Bool(false)), ("dnssec", Value::Bool(false))]),
        obj(vec![("id", Value::String("unbound_local".into())), ("name", Value::String("Local Unbound Recursive".into())), ("servers", Value::String("127.0.0.1#5335".into())), ("dot", Value::Bool(false)), ("dnssec", Value::Bool(true))]),
    ]
}

pub fn default_config() -> Value {
    let mut cats = BTreeMap::new();
    for (id, _, _) in CATEGORIES {
        let on = matches!(*id, "ads" | "tracking" | "malware" | "phishing" | "cryptomining");
        cats.insert((*id).to_string(), Value::Bool(on));
    }
    obj(vec![
        ("enabled", Value::Bool(true)),
        ("response_mode", Value::String("nxdomain".into())),
        ("upstream_profile", Value::String("cloudflare_malware".into())),
        ("block_external_dns_53", Value::Bool(true)),
        ("dns_enforcement_version", Value::Number(1.0)),
        ("ai_async_classification", Value::Bool(true)),
        ("categories", Value::Object(cats)),
        ("allowlist", Value::Array(vec![Value::String("fw.aegis.lab".into()), Value::String("debian.org".into()), Value::String("github.com".into()), Value::String("githubusercontent.com".into()), Value::String("githubassets.com".into())])),
        ("blocklist", Value::Array(Vec::new())),
        ("source_policy_version", Value::Number(1.0)),
        ("sources", Value::Array(source_catalog())),
        ("updated_epoch", Value::Number(now_epoch() as f64)),
    ])
}

pub fn load_ai_mode() -> crate::ai::AiMode {
    fs::read_to_string(AI_MODE_FILE).ok().and_then(|s|parse(&s).ok())
        .and_then(|v|v.get_str("mode").and_then(crate::ai::AiMode::parse))
        .unwrap_or(crate::ai::AiMode::Advisory)
}

pub fn save_ai_mode(mode: crate::ai::AiMode) -> Result<(), String> {
    let v=obj(vec![("mode",Value::String(mode.as_str().into()))]);
    atomic_write_file(Path::new(AI_MODE_FILE), v.to_json_string().as_bytes(), Some(0o640)).map_err(|e|e.to_string())
}

pub fn native_unbound() -> bool {
    Path::new("/etc/unbound/unbound.conf.d/aegis-installer-lan.conf").exists()
        || Path::new(UNBOUND_SHIELD_CONF).exists()
}

pub const NATIVE_LISTEN_CONF: &str = "/etc/unbound/unbound.conf.d/aegis-installer-lan.conf";

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct DnsLan { pub interface: String, pub addr: std::net::Ipv4Addr, pub network: String }

fn assigned_dns_lans(assignments:&[Value],live:&[crate::network::DiscoveredInterface],install:&Value,dhcp:&Value)->Vec<DnsLan> {
    let mut result=Vec::new();
    for a in assignments {
        if a.get_bool("enabled")!=Some(true) {continue;}
        let name=a.get_str("name").unwrap_or("");
        if crate::policy::validate_interface_name(name).is_err(){continue;}
        let Some(cidr)=a.get_str("cidr") else {continue;};
        // A combined LAN/management port remains a protected client network.
        // Dedicated management-only ports are not redirected unless they host an explicitly enabled DHCP scope.
        let managed_client = match a.get_str("role") {
            Some("LAN"|"VLAN"|"DMZ") => true,
            Some("MGMT") => (install.get_str("lan_interface")==Some(name) && install.get_str("lan_cidr")==Some(cidr)) ||
                crate::services::dhcp_scopes(dhcp).iter().any(|scope| scope.get_bool("enabled")==Some(true) && scope.get_str("interface")==Some(name) && crate::services::dhcp_subnet_matches(scope,cidr)),
            _ => false,
        };
        if !managed_client {continue;}
        let Some((ip,prefix))=cidr.split_once('/') else {continue;};
        let Ok(addr)=ip.parse::<std::net::Ipv4Addr>() else {continue;};
        let Ok(p)=prefix.parse::<u32>() else {continue;};
        if p==0 || p>30 || addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {continue;}
        if !live.iter().any(|i|i.name==name && i.ipv4.iter().any(|v|v==cidr)){continue;}
        let mask=u32::MAX << (32-p);
        result.push(DnsLan{interface:name.into(),addr,network:format!("{}/{}",std::net::Ipv4Addr::from(u32::from(addr)&mask),p)});
    }
    result.sort_by(|a,b|a.interface.cmp(&b.interface));
    result.dedup_by(|a,b|a.interface==b.interface);
    result
}
pub fn native_dns_lans()->Vec<DnsLan>{
    let install=fs::read_to_string("/etc/aegis/installer-summary.json").ok().and_then(|s|parse(&s).ok()).unwrap_or(Value::Null);
    assigned_dns_lans(&crate::services::dhcp_interfaces(),&crate::network::discover_interfaces(),&install,&crate::services::load_dhcpv4())
}
pub fn render_native_dns_listeners(lans:&[DnsLan])->String{
    let mut out=String::from("# AEGIS managed LAN DNS listeners
server:
  interface: 127.0.0.1@53
");
    let mut ips=BTreeSet::new();let mut nets=BTreeSet::new();
    for lan in lans {
        if ips.insert(lan.addr) {out.push_str(&format!("  interface: {}@53
",lan.addr));}
        if nets.insert(&lan.network) {out.push_str(&format!("  access-control: {} allow
",lan.network));}
    }
    out
}
pub fn render_dns_redirect(lans:&[DnsLan],enabled:bool)->String {
    let mut out=String::from("add table inet aegis_dns_guard
delete table inet aegis_dns_guard
table inet aegis_dns_guard {
 chain redirect_dns { type nat hook prerouting priority -105; policy accept;
");
    if enabled {for lan in lans {
        // Explicit IPv4 destination matches the Unbound bound address; only ingress LAN/VLAN/DMZ.
        out.push_str(&format!(r#"  iifname "{}" ip saddr {} udp dport 53 counter dnat ip to {}:53
  iifname "{}" ip saddr {} tcp dport 53 counter dnat ip to {}:53
"#,lan.interface,lan.network,lan.addr,lan.interface,lan.network,lan.addr));
    }}
    out.push_str(" }\n chain prevent_dns_bypass { type filter hook forward priority -10; policy accept;\n");
    if enabled {
        // Only verified LAN ingress interfaces are covered. IPv6 has no managed
        // resolver listener yet; deny forwarded IPv6 DNS rather than claim interception.
        // HTTPS/443 is intentionally never blanket-blocked (DoH requires endpoint policy).
        let mut interfaces=BTreeSet::new();
        for lan in lans {
            if interfaces.insert(&lan.interface) {
                for proto in ["tcp","udp"] {
                    out.push_str(&format!(r#"  iifname "{}" meta nfproto ipv6 {} dport 53 counter drop
  iifname "{}" {} dport 853 counter drop
"#,lan.interface,proto,lan.interface,proto));
                }
            }
        }
    }
    out.push_str(" }\n}\n");out
}
fn dns_wire_probe(server:std::net::Ipv4Addr,domain:&str,qtype:u16)->Result<(u8,u16,bool),String>{
    use std::{net::UdpSocket,time::Duration};
    let d=normalize_domain(domain).ok_or("invalid domain")?;
    let id=(now_epoch() as u16)^((qtype as u16)<<8);
    let mut q=Vec::new();
    for n in [id,0x0100,1,0,0,0] {q.extend_from_slice(&n.to_be_bytes());}
    for l in d.split('.') {q.push(l.len() as u8);q.extend_from_slice(l.as_bytes());}
    q.push(0);q.extend_from_slice(&qtype.to_be_bytes());q.extend_from_slice(&1u16.to_be_bytes());
    let sock=UdpSocket::bind("0.0.0.0:0").map_err(|e|e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_millis(750))).map_err(|e|e.to_string())?;
    sock.connect((server,53)).map_err(|e|e.to_string())?;
    sock.send(&q).map_err(|e|e.to_string())?;
    let mut buf=[0u8;4096];let n=sock.recv(&mut buf).map_err(|e|e.to_string())?;
    let b=&buf[..n];
    if n<12 || b[..2]!=id.to_be_bytes() || b[2]&0x80==0 || b[2]&2!=0 {return Err("invalid or truncated DNS response".into());}
    let rcode=b[3]&15;let answers=u16::from_be_bytes([b[6],b[7]]);
    // For null responses inspect actual RDATA; do not infer a block from answer count.
    let mut offset=12;
    fn skip_name(b:&[u8],o:&mut usize)->Option<()> {
        loop {let len=*b.get(*o)?;*o+=1;if len==0{return Some(());}if len&0xc0==0xc0{b.get(*o)?;*o+=1;return Some(());}if len>63{return None;}*o+=len as usize;if *o>b.len(){return None;}}
    }
    let qd=u16::from_be_bytes([b[4],b[5]]);
    for _ in 0..qd {skip_name(b,&mut offset).ok_or("invalid question")?;offset+=4;}
    let mut zero=false;let mut nonzero=false;
    for _ in 0..answers {skip_name(b,&mut offset).ok_or("invalid answer name")?;
        let rr=b.get(offset..offset+10).ok_or("invalid answer")?;
        let typ=u16::from_be_bytes([rr[0],rr[1]]);let len=u16::from_be_bytes([rr[8],rr[9]]) as usize;offset+=10;
        let data=b.get(offset..offset+len).ok_or("invalid record")?;offset+=len;
        if typ==qtype && ((typ==1&&len==4)||(typ==28&&len==16)){if data.iter().all(|v|*v==0){zero=true;}else{nonzero=true;}}
    }
    Ok((rcode,answers,zero&&!nonzero))
}
pub fn test_live_resolution(cfg:&Value,domain:&str)->Value {
    let mut decision=evaluate_domain(cfg,domain).as_object().cloned().unwrap_or_default();
    if let Some(domain)=normalize_domain(domain) {
        let block=decision.get("decision").and_then(Value::as_str)==Some("block");
        let zero=cfg.get_str("response_mode")==Some("zero_ip");
        let mut probes=Vec::new();
        // Both IPv4 and IPv6 records queried at the actual local resolver (not the policy simulator).
        for (typ,label) in [(1,"A"),(28,"AAAA")] {
            let result=dns_wire_probe(std::net::Ipv4Addr::LOCALHOST,&domain,typ);
            let probe=match result{
                Ok((rc,answers,null))=>obj(vec![("type",Value::String(label.into())),("rcode",Value::Number(rc as f64)),("answers",Value::Number(answers as f64)),("matches_block_response",Value::Bool(block && (if zero {rc==0 && null}else{rc==3}))) ]),
                Err(e)=>obj(vec![("type",Value::String(label.into())),("error",Value::String(e))]),
            };probes.push(probe);
        }
        let confirmed=block&&probes.iter().all(|p|p.get_bool("matches_block_response")==Some(true));
        decision.insert("resolver".into(),Value::String("127.0.0.1:53".into()));
        decision.insert("probes".into(),Value::Array(probes));
        decision.insert("matches_block_response".into(),Value::Bool(confirmed));
    }
    Value::Object(decision)
}
pub fn native_dns_ready(server:std::net::Ipv4Addr)->bool{
    dns_wire_probe(server,"dns-shield-ready.aegis.invalid",1).map(|(r,n,_)|r==0&&n>0).unwrap_or(false) && native_dns_probe(server,"dns-shield-block.aegis.invalid",true)
}
pub fn native_dns_probe(server:std::net::Ipv4Addr,domain:&str,zero:bool)->bool{
    [1,28].into_iter().all(|typ|dns_wire_probe(server,domain,typ).map(|(r,_,n)|if zero{r==0&&n}else{r==3}).unwrap_or(false))
}

// Only fixed, reviewed HTTPS URLs are fetched. Never trust a client-supplied URL.
const SOURCES: &[(&str,&str,&str,&str,&str)] = &[
    ("hagezi","HaGeZi Multi Pro","https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro.txt","plain","GPL-3.0"),
    ("oisd","OISD Big","https://big.oisd.nl/domainswild","plain","See upstream"),
    ("stevenblack","StevenBlack Hosts","https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts","hosts","MIT"),
    ("adult","Adult category (ShadowWhisperer)","https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Adult","plain","Unlicense"),
];
const MAX_FEED_BYTES:usize=16*1024*1024;
const MAX_FEED_DOMAINS:usize=350_000;
pub fn source_catalog()->Vec<Value> {
    SOURCES.iter().map(|(id,name,url,format,license)|obj(vec![("id",Value::String((*id).into())),("name",Value::String((*name).into())),("url",Value::String((*url).into())),("format",Value::String((*format).into())),("license",Value::String((*license).into())),("enabled",Value::Bool(*id=="hagezi")),("managed_by_category",Value::Bool(*id=="adult"))])).collect()
}
fn category_on(cfg:&Value,cat:&str)->bool {cfg.get("categories").and_then(|v|v.get_bool(cat)).unwrap_or(false)}
fn selected(cfg:&Value,id:&str)->bool {
    if !cfg.get_bool("enabled").unwrap_or(true){return false;}
    if id=="adult" {return category_on(cfg,"adult");}
    cfg.get("sources").and_then(Value::as_array).and_then(|a|a.iter().find(|x|x.get_str("id")==Some(id))).and_then(|s|s.get_bool("enabled")).unwrap_or(false)
}
fn source_config(cfg:&Value)->Value {
    let mut m=cfg.as_object().cloned().unwrap_or_default();
    // Previous releases exposed this switch without implementing it. Enable
    // enforcement on supported LANs by default; subsequent administrator opt-outs persist.
    if cfg.get_u64("dns_enforcement_version").unwrap_or(0)==0 {
        m.insert("block_external_dns_53".into(),Value::Bool(true));
        m.insert("dns_enforcement_version".into(),Value::Number(1.0));
    }
    let mut catalog=source_catalog();
    let old=cfg.get("sources").and_then(Value::as_array).unwrap_or(&[]);
    let migrate=cfg.get_u64("source_policy_version").unwrap_or(0)==0;
    for s in &mut catalog {
        let id=s.get_str("id").unwrap_or("").to_string();
        let enabled=if id=="adult" {category_on(cfg,"adult")} else if id=="hagezi" && migrate && (category_on(cfg,"ads")||category_on(cfg,"tracking")) {true} else {old.iter().find(|x|x.get_str("id")==Some(id.as_str())).and_then(|x|x.get_bool("enabled")).unwrap_or(id=="hagezi")};
        if let Value::Object(o)=s {o.insert("enabled".into(),Value::Bool(enabled));}
    }
    m.insert("source_policy_version".into(),Value::Number(1.0));
    m.insert("sources".into(),Value::Array(catalog));
    Value::Object(m)
}
pub fn load_config() -> Value {
    let cfg=fs::read_to_string(CFG_FILE).ok().and_then(|s|parse(&s).ok()).unwrap_or_else(default_config);
    source_config(&cfg)
}
fn feed_path(id:&str)->std::path::PathBuf {Path::new(DNS_SHIELD_DIR).join(format!("feed-{id}.domains"))}
fn feed_status_path(id:&str)->std::path::PathBuf {Path::new(DNS_SHIELD_DIR).join(format!("feed-{id}.status.json"))}
fn read_feed_status(id:&str)->Value {fs::read_to_string(feed_status_path(id)).ok().and_then(|s|parse(&s).ok()).unwrap_or(Value::Null)}
fn publish_feed(path:&Path,bytes:&[u8])->Result<(),String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp=path.with_extension(format!("{}.{}.tmp",std::process::id(),now_epoch()));
    let mut f=fs::OpenOptions::new().create_new(true).write(true).mode(0o644).open(&tmp).map_err(|e|e.to_string())?;
    let result=(||{f.write_all(bytes)?;f.sync_all()?;fs::rename(&tmp,path)})();
    if result.is_err(){let _=fs::remove_file(tmp);}
    result.map_err(|e|e.to_string())
}
fn protected_feed_domain(d:&str)->bool {
    !d.contains('.') || ["local","lan","localhost","internal","home.arpa","in-addr.arpa","ip6.arpa","debian.org","github.com","githubusercontent.com","githubassets.com","cdn.jsdelivr.net","oids.nl","oisd.nl","aegis.local","aegis.lab","inmg.com.br"].iter().any(|r|domain_matches(d,r))
}
fn parse_feed(raw:&str)->Result<Vec<String>,String> {
    let entries=parse_filter_list_lines(raw,MAX_FEED_DOMAINS+1);
    if entries.len()>MAX_FEED_DOMAINS{return Err("Feed exceeds bounded domain count; previous list retained".into());}
    let clean:Vec<_>=entries.into_iter().filter(|d|!protected_feed_domain(d)).collect();
    if clean.len()<100{return Err("Feed empty or incomplete; previous list retained".into());}
    Ok(clean)
}
/// Fetch only built-in domains, without redirects or proxy configuration. Bounded
/// transfer and no user-controlled URL; last good cache remains on any failure.
pub fn refresh_enabled_feeds(cfg:&Value,force:bool)->Value {
    let _=fs::create_dir_all(DNS_SHIELD_DIR);
    let mut results=Vec::new();
    for (id,_,url,_,_) in SOURCES {
        if !selected(cfg,id){continue;}
        use std::os::unix::fs::PermissionsExt;
        for path in [feed_path(id),feed_status_path(id)] {
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(f)=fs::OpenOptions::new().read(true).custom_flags(0x20000|0x800).open(&path) {
                if f.metadata().map(|m|m.is_file()).unwrap_or(false) {let _=f.set_permissions(fs::Permissions::from_mode(0o644));}
            }
        }
        let previous=read_feed_status(id);
        let last=previous.get_u64("last_attempt").unwrap_or(0);
        let success=previous.get_u64("last_success").unwrap_or(0);
        let now=now_epoch();
        if !force && ((success>0 && now.saturating_sub(success)<86400 && feed_path(id).is_file()) || (last>0 && now.saturating_sub(last)<300)) {continue;}
        let result=(||->Result<usize,String>{
            let output=Command::new("curl").args(["--disable","--fail","--silent","--show-error","--proto","=https","--noproxy","*","--connect-timeout","8","--max-time","25","--max-filesize","16777216",url]).output().map_err(|e|e.to_string())?;
            if !output.status.success(){return Err(format!("Feed HTTP/transport failure (curl exit {:?})",output.status.code()));}
            if output.stdout.len()>MAX_FEED_BYTES{return Err("Feed byte limit exceeded".into());}
            let raw=std::str::from_utf8(&output.stdout).map_err(|_|"Feed invalid UTF-8".to_string())?;
            let domains=parse_feed(raw)?;
            publish_feed(&feed_path(id),domains.join("\n").as_bytes())?;
            Ok(domains.len())
        })();
        let status=match result {
            Ok(n)=>obj(vec![("last_attempt",Value::Number(now as f64)),("last_success",Value::Number(now as f64)),("last_count",Value::Number(n as f64)),("state",Value::String("cached".into()))]),
            Err(e)=>obj(vec![("last_attempt",Value::Number(now as f64)),("last_success",Value::Number(success as f64)),("last_count",Value::Number(previous.get_u64("last_count").unwrap_or(0) as f64)),("state",Value::String(if feed_path(id).is_file() {"stale"} else {"error"}.into())),("error",Value::String(e))]),
        };
        let _=publish_feed(&feed_status_path(id),status.to_json_string().as_bytes());
        results.push(obj(vec![("id",Value::String((*id).into())),("status",status)]));
    }
    Value::Array(results)
}
type FeedSet=std::sync::Arc<BTreeSet<String>>;
fn feed_domains(id:&str)->FeedSet {
    use std::sync::{Mutex,OnceLock};
    type Cache=BTreeMap<String,(Option<std::time::SystemTime>,u64,FeedSet)>;
    static CACHE:OnceLock<Mutex<Cache>>=OnceLock::new();
    let path=feed_path(id);
    let meta=fs::metadata(&path).ok().filter(|m|m.is_file()&&m.len()<=MAX_FEED_BYTES as u64);
    let stamp=meta.as_ref().and_then(|m|m.modified().ok());
    let len=meta.as_ref().map(|m|m.len()).unwrap_or(0);
    let mut cache=CACHE.get_or_init(||Mutex::new(BTreeMap::new())).lock().unwrap_or_else(|e|e.into_inner());
    if let Some((t,n,values))=cache.get(id){if *t==stamp && *n==len{return values.clone();}}
    let set=std::sync::Arc::new(if meta.is_some(){fs::read_to_string(&path).ok().map(|s|s.lines().take(MAX_FEED_DOMAINS).filter_map(normalize_domain).filter(|d|!protected_feed_domain(d)).collect()).unwrap_or_default()}else{BTreeSet::new()});
    cache.insert(id.into(),(stamp,len,set.clone())); set
}
fn domain_in_set<'a>(d:&'a str,set:&BTreeSet<String>)->Option<&'a str> {
    let mut part=d;
    loop {if set.contains(part){return Some(part);} if let Some((_,tail))=part.split_once('.') {part=tail;} else{return None;}}
}
fn configured_feed_match(cfg:&Value,d:&str)->Option<(String,String)> {
    for (id,_,_,_,_) in SOURCES {
        if selected(cfg,id) {if let Some(rule)=domain_in_set(d,&feed_domains(id)){return Some(((*id).into(),rule.into()));}}
    }
    None
}
fn append_feed_domains(cfg:&Value,set:&mut BTreeSet<String>) {
    for (id,_,_,_,_) in SOURCES {if selected(cfg,id){set.extend(feed_domains(id).iter().cloned());}}
}
fn sources_with_status(cfg:&Value)->Value {
    let mut sources=cfg.get("sources").and_then(Value::as_array).map(|a|a.to_vec()).unwrap_or_default();
    for source in &mut sources {
        let id=source.get_str("id").unwrap_or("").to_owned();
        let status=read_feed_status(&id);
        let count=if selected(cfg,&id){feed_domains(&id).len()}else{0};
        if let Value::Object(m)=source {
            m.insert("last_count".into(),Value::Number(count as f64));
            m.insert("state".into(),Value::String(if !selected(cfg,&id){"disabled"}else if count==0{status.get_str("state").unwrap_or("pending")}else{status.get_str("state").unwrap_or("cached")}.into()));
            m.insert("last_success".into(),Value::Number(status.get_u64("last_success").unwrap_or(0) as f64));
            if let Some(e)=status.get_str("error"){m.insert("error".into(),Value::String(e.into()));}
        }
    }
    Value::Array(sources)
}

pub fn save_config(cfg: &Value) -> Result<Value, String> {
    fs::create_dir_all(DNS_SHIELD_DIR).map_err(|e| format!("dns_shield mkdir failed: {e}"))?;
    let mut m = cfg.as_object().cloned().unwrap_or_default();
    // Sanitize allowlist/blocklist domains
    for k in ["allowlist", "blocklist"] {
        if let Some(Value::Array(arr)) = m.get(k).cloned() {
            let clean: Vec<Value> = arr.iter()
                .filter_map(|v| v.as_str())
                .filter_map(normalize_domain)
                .map(Value::String)
                .collect();
            m.insert(k.into(), Value::Array(clean));
        }
    }
    m.insert("updated_epoch".into(), Value::Number(now_epoch() as f64));
    let out = source_config(&Value::Object(m));
    atomic_write_file(Path::new(CFG_FILE), out.to_json_string().as_bytes(), Some(0o640))
        .map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn normalize_domain(raw: &str) -> Option<String> {
    let s = raw.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 || s.contains('/') || s.contains(' ') || s.contains(';') {
        return None;
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') {
        return None;
    }
    // Reject IP literals as domain rules
    if s.split('.').any(|p| p.is_empty() || p.len()>63 || p.starts_with('-') || p.ends_with('-')) { return None; }
    if s.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    Some(s)
}

/// Validates filter list URLs against SSRF (must be https://, reject loopback/RFC1918/metadata hosts).
pub fn validate_source_url(url: &str) -> Result<(), String> {
    let u = url.trim().to_ascii_lowercase();
    if !u.starts_with("https://") {
        return Err("Only HTTPS filter list URLs are permitted".into());
    }
    let host_part = u.trim_start_matches("https://").split('/').next().unwrap_or("");
    let host = host_part.split(':').next().unwrap_or("");
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".local")
        || host.starts_with("127.")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.starts_with("169.254.")
        || host.starts_with("172.16.")
        || host.starts_with("172.17.")
        || host.starts_with("172.18.")
        || host.starts_with("172.19.")
        || host.starts_with("172.2")
        || host.starts_with("172.30.")
        || host.starts_with("172.31.")
        || host.contains('[')
    {
        return Err("SSRF protection rejected private or local filter list URL".into());
    }
    Ok(())
}

/// Parses hosts-file, plain-domain, or Adblock `||domain^` entries (ignores cosmetic/script rules!).
pub fn parse_filter_list_lines(raw: &str, max_entries: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for ln in raw.lines() {
        let t = ln.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('!') || t.contains("##") || t.contains("#@#") || t.contains("#?#") {
            continue;
        }
        let cand = if let Some(rest) = t.strip_prefix("||") {
            rest.split('^').next().unwrap_or("").split('$').next().unwrap_or("")
        } else if t.starts_with("0.0.0.0 ") || t.starts_with("127.0.0.1 ") {
            t.split_whitespace().nth(1).unwrap_or("")
        } else {
            t.split_whitespace().next().unwrap_or("")
        };
        if let Some(dom) = normalize_domain(cand) {
            if dom != "localhost" && dom.contains('.') {
                seen.insert(dom);
                if seen.len() >= max_entries { break; }
            }
        }
    }
    seen.into_iter().collect()
}

fn domain_matches(query: &str, rule: &str) -> bool {
    query == rule || query.ends_with(&format!(".{rule}"))
}

/// Evaluates exact policy precedence: allowlist > explicit blocklist > enabled categories > default allow.
pub fn evaluate_domain(cfg: &Value, raw_domain: &str) -> Value {
    let Some(dom) = normalize_domain(raw_domain) else {
        return obj(vec![("domain", Value::String(raw_domain.into())), ("decision", Value::String("invalid".into())), ("reason", Value::String("Invalid domain syntax".into()))]);
    };
    if !cfg.get_bool("enabled").unwrap_or(true) {
        return obj(vec![("domain", Value::String(dom)), ("decision", Value::String("allow".into())), ("layer", Value::String("DNS Shield".into())), ("reason", Value::String("DNS Shield disabled".into()))]);
    }
    if let Some(Value::Array(allow)) = cfg.get("allowlist") {
        for a in allow {
            if let Some(rule) = a.as_str() {
                if domain_matches(&dom, rule) {
                    return obj(vec![("domain", Value::String(dom)), ("decision", Value::String("allow".into())), ("layer", Value::String("DNS Shield".into())), ("matched_rule", Value::String(rule.into())), ("category", Value::String("allowlist".into())), ("reason", Value::String("Matched explicit administrator allowlist".into()))]);
                }
            }
        }
    }
    if let Some(Value::Array(block)) = cfg.get("blocklist") {
        for b in block {
            if let Some(rule) = b.as_str() {
                if domain_matches(&dom, rule) {
                    return obj(vec![("domain", Value::String(dom)), ("decision", Value::String("block".into())), ("layer", Value::String("DNS Shield".into())), ("matched_rule", Value::String(rule.into())), ("category", Value::String("custom_blocklist".into())), ("response", Value::String(cfg.get_str("response_mode").unwrap_or("nxdomain").into())), ("reason", Value::String("Matched explicit administrator blocklist".into()))]);
                }
            }
        }
    }
    if let Some(Value::Object(cats)) = cfg.get("categories") {
        for (cat, on_v) in cats {
            if on_v.as_bool().unwrap_or(false) {
                for rule in category_seed_domains(cat) {
                    if domain_matches(&dom, rule) {
                        return obj(vec![("domain", Value::String(dom)), ("decision", Value::String("block".into())), ("layer", Value::String("DNS Shield".into())), ("matched_rule", Value::String((*rule).into())), ("category", Value::String(cat.clone())), ("response", Value::String(cfg.get_str("response_mode").unwrap_or("nxdomain").into())), ("reason", Value::String(format!("Blocked by category '{cat}'")))]);
                    }
                }
            }
        }
    }
    if let Some((id,rule))=configured_feed_match(cfg,&dom) {
        return obj(vec![("domain",Value::String(dom)),("decision",Value::String("block".into())),("layer",Value::String("DNS Shield".into())),("matched_rule",Value::String(rule)),("category",Value::String(if id=="adult" {"adult".into()}else{"feed".into()})),("source",Value::String(id)),("response",Value::String(cfg.get_str("response_mode").unwrap_or("nxdomain").into())),("reason",Value::String("Matched synchronized DNS feed".into()))]);
    }
    obj(vec![("domain", Value::String(dom)), ("decision", Value::String("allow".into())), ("layer", Value::String("DNS Shield".into())), ("category", Value::String("none".into())), ("reason", Value::String("No blocking rule matched".into()))])
}

/// The native appliance uses Unbound on LAN:53 (DHCP remains port=0).
/// A more-specific transparent zone overrides an ancestor's blocked zone.
pub fn render_unbound_shield_conf(cfg: &Value) -> String {
    let mut out = String::from("# AEGIS DNS Shield — managed\nserver:\n");
    if cfg.get_bool("enabled").unwrap_or(true) {out.push_str("  log-queries: yes\n  log-local-actions: yes\n");} else {out.push_str("  log-queries: no\n  log-local-actions: no\n");}
    if !cfg.get_bool("enabled").unwrap_or(true) { return out; }
    out.push_str("  local-zone: \"dns-shield-ready.aegis.invalid.\" static\n  local-data: \"dns-shield-ready.aegis.invalid. 60 IN A 192.0.2.53\"\n  local-zone: \"dns-shield-block.aegis.invalid.\" always_null\n");
    let mut allow = BTreeSet::new();
    let mut block = BTreeSet::new();
    for (key, set) in [("allowlist", &mut allow), ("blocklist", &mut block)] {
        if let Some(arr) = cfg.get(key).and_then(|v| v.as_array()) {
            for v in arr { if let Some(d) = v.as_str().and_then(normalize_domain) { if !matches!(d.as_str(),"dns-shield-ready.aegis.invalid"|"dns-shield-block.aegis.invalid"){set.insert(d);} } }
        }
    }
    if let Some(Value::Object(cats)) = cfg.get("categories") {
        for (cat,on) in cats {
            if on.as_bool().unwrap_or(false) {
                for d in category_seed_domains(cat) { block.insert((*d).into()); }
            }
        }
    }
    append_feed_domains(cfg,&mut block);
    let kind=if cfg.get_str("response_mode")==Some("zero_ip") {"always_null"} else {"always_nxdomain"};
    for d in block.iter().filter(|d| !allow.iter().any(|a|domain_matches(d,a))) {
        out.push_str(&format!("  local-zone: \"{d}.\" {kind}\n"));
    }
    for d in allow.iter().filter(|a| block.iter().any(|b|domain_matches(a,b))) {
        out.push_str(&format!("  local-zone: \"{d}.\" transparent\n"));
    }
    out
}

/// Renders `/etc/dnsmasq.d/aegis-dns-shield.conf` from active DNS Shield config (zero port conflicts!).
pub fn render_dnsmasq_shield_conf(cfg: &Value) -> String {
    if !cfg.get_bool("enabled").unwrap_or(true) {
        return "# AEGIS DNS Shield (disabled)\n".into();
    }
    let mode = cfg.get_str("response_mode").unwrap_or("nxdomain");
    let target = if mode == "zero_ip" { "0.0.0.0" } else { "" };
    let mut allow_set: BTreeSet<String> = BTreeSet::new();
    if let Some(Value::Array(arr)) = cfg.get("allowlist") {
        for v in arr {
            if let Some(s) = v.as_str().and_then(normalize_domain) { allow_set.insert(s); }
        }
    }
    let mut blocked: BTreeSet<String> = BTreeSet::new();
    if let Some(Value::Array(arr)) = cfg.get("blocklist") {
        for v in arr {
            if let Some(s) = v.as_str().and_then(normalize_domain) { blocked.insert(s); }
        }
    }
    if let Some(Value::Object(cats)) = cfg.get("categories") {
        for (cat, on_v) in cats {
            if on_v.as_bool().unwrap_or(false) {
                for rule in category_seed_domains(cat) { blocked.insert((*rule).to_string()); }
            }
        }
    }
    append_feed_domains(cfg,&mut blocked);
    let mut out = String::from("# Generated by AEGIS DNS Shield (managed — do not edit manually)\n");
    for dom in &blocked {
        if allow_set.iter().any(|a| domain_matches(dom, a)) { continue; }
        if target.is_empty() {
            out.push_str(&format!("address=/{dom}/\n"));
        } else {
            out.push_str(&format!("address=/{dom}/{target}\n"));
        }
    }
    out
}

/// Real DNS stats & recent query log parsed from journald (`aegis-lab-dnsmasq` or `dnsmasq`). Zero mock data!
pub fn live_stats() -> Value {
    if native_unbound() {
        if let Some(v)=fs::read_to_string(AI_STATE_FILE).ok().and_then(|s|parse(&s).ok()).filter(|v|now_epoch().saturating_sub(v.get_u64("timestamp").unwrap_or(0))<90).and_then(|v|v.get("stats").cloned()) { return v; }
    }
    collect_live_stats()
}

fn parse_unbound_block_action<'a>(p: &[&'a str]) -> Option<(&'a str,String,&'a str)> {
    if p.len()!=6 || !matches!(p[1],"always_nxdomain"|"always_null") || p[5]!="IN" { return None; }
    let (client,_) = p[2].rsplit_once('@')?;
    client.parse::<std::net::IpAddr>().ok()?;
    let zone=normalize_domain(p[0])?;
    let domain=normalize_domain(p[3])?;
    if domain!=zone && !domain.ends_with(&format!(".{zone}")) { return None; }
    Some((client,domain,p[4]))
}

#[test]
fn unbound_local_block_action_only() {
    assert_eq!(parse_unbound_block_action(&["qa.example.","always_nxdomain","127.0.0.1@43547","ads.qa.example.","A","IN"]),Some(("127.0.0.1","ads.qa.example".into(),"A")));
    assert!(parse_unbound_block_action(&["qa.example.","static","127.0.0.1@43547","ok.qa.example.","A","IN"]).is_none());
    assert!(parse_unbound_block_action(&["127.0.0.1","bad.qa.example.","A","IN","NXDOMAIN","0.1","1","47"]).is_none());
}

pub fn collect_live_stats() -> Value {
    let mut total = 0u64;
    let mut blocked = 0u64;
    let mut cached = 0u64;
    let mut domains: BTreeMap<String, u64> = BTreeMap::new();
    let mut blocked_domains: BTreeMap<String, u64> = BTreeMap::new();
    let mut clients: BTreeMap<String, u64> = BTreeMap::new();
    let mut recent = Vec::new();
    let mut collector_ok = false;

    for unit in ["aegis-lab-dnsmasq", "dnsmasq"] {
        if let Ok(o) = Command::new("journalctl").args(["-u", unit, "--no-pager", "-n", "400", "-o", "short-unix"]).output() {
            if o.status.success() {
                collector_ok = true;
            }
            let txt = String::from_utf8_lossy(&o.stdout);
            for ln in txt.lines() {
                let ts_epoch = ln.split_whitespace().next()
                    .and_then(|s| s.split('.').next())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                if ln.contains("query[") {
                    total += 1;
                    if let Some(after) = ln.split("query[").nth(1) {
                        let qtype = after.split(']').next().unwrap_or("A").to_string();
                        let rest = after.split(']').nth(1).unwrap_or("");
                        let parts: Vec<&str> = rest.split_whitespace().collect();
                        if parts.len() >= 3 {
                            let qdom = parts[0].to_string();
                            let cli = parts[2].to_string();
                            *domains.entry(qdom.clone()).or_insert(0) += 1;
                            *clients.entry(cli.clone()).or_insert(0) += 1;
                            recent.push(obj(vec![
                                ("timestamp_epoch", Value::Number(ts_epoch as f64)),
                                ("domain", Value::String(qdom)),
                                ("qtype", Value::String(qtype)),
                                ("client", Value::String(cli)),
                                ("event", Value::String("allowed".into())),
                                ("resolver", Value::String(unit.into())),
                            ]));
                        }
                    }
                } else if ln.contains("config ") && (ln.contains("is NXDOMAIN") || ln.contains("is 0.0.0.0")) {
                    blocked += 1;
                    if let Some(after) = ln.split("config ").nth(1) {
                        let qdom = after.split_whitespace().next().unwrap_or("").to_string();
                        if !qdom.is_empty() { *blocked_domains.entry(qdom.clone()).or_insert(0) += 1; }
                        recent.push(obj(vec![
                            ("timestamp_epoch", Value::Number(ts_epoch as f64)),
                            ("domain", Value::String(qdom)),
                            ("qtype", Value::String("A".into())),
                            ("client", Value::String(String::new())),
                            ("event", Value::String("blocked".into())),
                            ("resolver", Value::String("dns-shield".into())),
                        ]));
                    }
                } else if ln.contains("cached ") {
                    cached += 1;
                }
            }
            if total > 0 { break; }
        }
    }
    let mut policy_matches = blocked;
    if Path::new(UNBOUND_SHIELD_CONF).exists() {
        total=0; blocked=0; policy_matches=0; cached=0; domains.clear(); blocked_domains.clear(); clients.clear(); recent.clear();
        collector_ok=false;
        if let Ok(o)=Command::new("journalctl").args(["-u","unbound","--no-pager","-n","500","--since","2 minutes ago","-o","short-unix"]).output() {
            collector_ok=o.status.success();
            let cfg=load_config();
            for ln in String::from_utf8_lossy(&o.stdout).lines() {
                let Some(rest)=ln.split("info: ").nth(1) else { continue; };
                let p:Vec<&str>=rest.split_whitespace().collect();
                if let Some((client,domain,qtype)) = parse_unbound_block_action(&p) {
                    if let Some(event) = recent.iter_mut().rev().find(|v| v.get_str("client")==Some(client) && v.get_str("domain")==Some(domain.as_str()) && v.get_str("qtype")==Some(qtype) && v.get_str("event")!=Some("blocked")) {
                        if let Value::Object(ref mut m) = event { m.insert("event".into(), Value::String("blocked".into())); }
                        blocked += 1;
                        *blocked_domains.entry(domain).or_insert(0) += 1;
                    }
                    continue;
                }
                if p.len()!=4 || p[0].parse::<std::net::IpAddr>().is_err() || p[3]!="IN" {continue;}
                let Some(domain)=normalize_domain(p[1]) else {continue;};
                if domain=="dns-shield-ready.aegis.invalid"||domain=="dns-shield-block.aegis.invalid"{continue;}
                let ts=ln.split_whitespace().next().and_then(|s|s.split('.').next()).and_then(|s|s.parse::<u64>().ok()).unwrap_or(0);
                let policy=evaluate_domain(&cfg,&domain);
                let matched=policy.get_str("decision")==Some("block");
                total+=1;
                // Query logs prove a query occurred, not the response; count policy matches separately.
                if matched {policy_matches+=1;}
                *domains.entry(domain.clone()).or_insert(0)+=1;
                *clients.entry(p[0].into()).or_insert(0)+=1;
                recent.push(obj(vec![("timestamp_epoch",Value::Number(ts as f64)),("domain",Value::String(domain)),("client",Value::String(p[0].into())),("qtype",Value::String(p[2].into())),("event",Value::String(if matched {"policy_match"} else {"observed"}.into())),("resolver",Value::String("unbound".into()))]));
            }
        }
    }
    recent.reverse();
    recent.truncate(80);

    let top = |m: BTreeMap<String, u64>| -> Vec<Value> {
        let mut v: Vec<(String, u64)> = m.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1));
        v.into_iter().take(10).map(|(k, c)| obj(vec![("name", Value::String(k)), ("count", Value::Number(c as f64))])).collect()
    };
    let blk_pct = if total > 0 { ((blocked as f64 / total as f64) * 1000.0).round() / 10.0 } else { 0.0 };
    let hit_pct = if total > 0 { ((cached as f64 / total as f64) * 1000.0).round() / 10.0 } else { 0.0 };

    obj(vec![
        ("timestamp_epoch", Value::Number(now_epoch() as f64)),
        ("counter_semantics", Value::String(if Path::new(UNBOUND_SHIELD_CONF).exists() {"resolver-local blocking action correlated to query log" } else {"dnsmasq response logs"}.into())),
        ("collector_status", Value::String(if collector_ok { "live".into() } else { "unavailable".into() })),
        ("total_queries", Value::Number(total as f64)),
        ("allowed_queries", Value::Number(total.saturating_sub(blocked) as f64)),
        ("policy_matches", Value::Number(policy_matches as f64)),
        ("blocked_queries", Value::Number(blocked as f64)),
        ("total_blocked", Value::Number(blocked as f64)),
        ("cached_queries", Value::Number(cached as f64)),
        ("cache_hits", Value::Number(cached as f64)),
        ("unique_clients", Value::Number(clients.len() as f64)),
        ("unique_domains", Value::Number(domains.len() as f64)),
        ("block_percent", Value::Number(blk_pct)),
        ("cache_hit_percent", Value::Number(hit_pct)),
        ("top_domains", Value::Array(top(domains))),
        ("top_blocked", Value::Array(top(blocked_domains))),
        ("top_clients", Value::Array(top(clients))),
        ("recent_events", Value::Array(recent)),
    ])
}

/// AI can only introduce bounded temporary domain containment in explicitly
/// authorized modes. Protected infrastructure and manual allowlists always win.
pub fn autonomous_cycle(cfg: &Value, mode: crate::ai::AiMode, stats: &Value, previous: &Value, now: u64) -> Value {
    use crate::ai::AiMode;
    use crate::dns::DnsAction;
    let enabled=cfg.get_bool("enabled").unwrap_or(true) && cfg.get_bool("ai_async_classification").unwrap_or(true);
    let automatic=enabled && matches!(mode,AiMode::ExplicitAutonomous|AiMode::HighSecurity);
    let protected=|d:&str| {
        !d.contains('.') || ["local","lan","localhost","internal","home.arpa","in-addr.arpa","ip6.arpa","debian.org","github.com","githubusercontent.com","githubassets.com","aegis.local","aegis.lab","inmg.com.br"].iter().any(|r|domain_matches(d,r))
        || evaluate_domain(cfg,d).get_str("category")==Some("allowlist")
    };
    let mut rules:BTreeMap<String,Value>=BTreeMap::new();
    if automatic {
        if let Some(old)=previous.get("rules").and_then(Value::as_array) {
            for r in old.iter().take(128) {
                if let Some(d)=r.get_str("domain").and_then(normalize_domain) {
                    if !protected(&d) && r.get_u64("expires_at").unwrap_or(0)>now && r.get_u64("expires_at").unwrap_or(0)<=now+300 {rules.insert(d,r.clone());}
                }
            }
        }
    }
    let mut findings=Vec::new();
    let mut seen=BTreeSet::new();
    let mut engine=crate::dns_intel::DnsIntelEngine::default();
    let mut added=0;
    if enabled && mode!=AiMode::Disabled {
        if let Some(events)=stats.get("recent_events").and_then(Value::as_array) {
            for ev in events.iter().take(80) {
                let ts=ev.get_u64("timestamp_epoch").unwrap_or(0);
                if ts>now || now.saturating_sub(ts)>60 {continue;}
                let Some(d)=ev.get_str("domain").and_then(normalize_domain) else {continue;};
                if protected(&d) || !seen.insert(d.clone()) || evaluate_domain(cfg,&d).get_str("decision")==Some("block") {continue;}
                let a=engine.evaluate(&d,"dns-shield","",ev.get_str("qtype").unwrap_or("A"),0.0,300,false);
                if matches!(a.action,DnsAction::Alert|DnsAction::Block) {
                    let mut record=a.to_json(false).as_object().cloned().unwrap_or_default();
                    let eligible=automatic && a.action==DnsAction::Block && a.confidence>=0.85 && a.evidence.len()>=2;
                    if eligible && added<8 && rules.len()<128 && !rules.contains_key(&d) {
                        record.insert("expires_at".into(),Value::Number((now+120) as f64));
                        rules.insert(d,Value::Object(record.clone())); added+=1;
                    }
                    findings.push(Value::Object(record));
                }
            }
        }
    }
    obj(vec![("mode",Value::String(mode.as_str().into())),("automatic",Value::Bool(automatic)),("timestamp",Value::Number(now as f64)),("engine",Value::String("local multi-signal DNS intelligence".into())),("external_ai",Value::Bool(false)),("rules",Value::Array(rules.into_values().collect())),("findings",Value::Array(findings)),("stats",stats.clone())])
}

pub fn with_ai_rules(cfg:&Value, state:&Value)->Value {
    let mut m=cfg.as_object().cloned().unwrap_or_default();
    let mut blocks=m.get("blocklist").and_then(Value::as_array).map(|a|a.to_vec()).unwrap_or_default();
    if let Some(rules)=state.get("rules").and_then(Value::as_array) {
        for r in rules { if let Some(d)=r.get_str("domain").and_then(normalize_domain) {blocks.push(Value::String(d));} }
    }
    m.insert("blocklist".into(),Value::Array(blocks)); Value::Object(m)
}

pub fn overview_json() -> Value {
    let mut cfg = load_config();
    let status=sources_with_status(&cfg);
    if let Value::Object(m)=&mut cfg {m.insert("sources".into(),status);}
    let cats: Vec<Value> = CATEGORIES.iter().map(|(id, name, desc)| {
        let on = cfg.get("categories").and_then(|m| m.get_bool(id)).unwrap_or(false);
        obj(vec![
            ("id", Value::String((*id).into())),
            ("name", Value::String((*name).into())),
            ("description", Value::String((*desc).into())),
            ("enabled", Value::Bool(on)),
            ("seed_count", Value::Number((category_seed_domains(id).len()+if *id=="adult" && on {feed_domains("adult").len()}else{0}) as f64)),
        ])
    }).collect();
    obj(vec![
        ("config", cfg),
        ("categories_meta", Value::Array(cats)),
        ("upstream_profiles", Value::Array(upstream_profiles())),
        ("stats", live_stats()),
        ("shield_file", Value::String(if Path::new(UNBOUND_SHIELD_CONF).exists() { UNBOUND_SHIELD_CONF } else { DNSMASQ_SHIELD_CONF }.into())),
        ("shield_file_exists", Value::Bool(Path::new(UNBOUND_SHIELD_CONF).exists() || Path::new(DNSMASQ_SHIELD_CONF).exists())),
        ("enforcement", fs::read_to_string("/var/lib/aegis/dns_shield/enforcement.json").ok().and_then(|s|parse(&s).ok()).filter(|v|now_epoch().saturating_sub(v.get_u64("timestamp").unwrap_or(0))<120).unwrap_or(Value::Null)),
        ("lan_resolvers", Value::Array(native_dns_lans().iter().map(|l|obj(vec![("interface",Value::String(l.interface.clone())),("address",Value::String(l.addr.to_string())),("network",Value::String(l.network.clone()))])).collect())),
        ("resolver_active", Value::Bool(Command::new("systemctl").args(["is-active","--quiet",if Path::new(UNBOUND_SHIELD_CONF).exists() {"unbound"} else {"dnsmasq"}]).status().map(|s|s.success()).unwrap_or(false))),
        ("ai_mode", Value::String(load_ai_mode().as_str().into())),
        ("ai_observation", fs::read_to_string(AI_STATE_FILE).ok().and_then(|s|parse(&s).ok()).filter(|v|now_epoch().saturating_sub(v.get_u64("timestamp").unwrap_or(0))<90).unwrap_or(Value::Null)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_private_relay_respects_tunnel_policy_and_allowlist() {
        let mut cfg = default_config();
        let domains = ["mask.icloud.com", "mask-h2.icloud.com"];
        for domain in domains { assert_ne!(evaluate_domain(&cfg,domain).get_str("decision"),Some("block")); }
        if let Value::Object(ref mut m)=cfg {
            if let Some(Value::Object(cats))=m.get_mut("categories"){cats.insert("tunnels".into(),Value::Bool(true));}
        }
        for domain in domains { assert_eq!(evaluate_domain(&cfg,domain).get_str("decision"),Some("block")); }
        if let Value::Object(ref mut m)=cfg {m.insert("allowlist".into(),Value::Array(vec![Value::String("mask.icloud.com".into())]));}
        assert_eq!(evaluate_domain(&cfg,"mask.icloud.com").get_str("decision"),Some("allow"));
    }

    #[test]
    fn combined_lan_management_is_protected_but_dedicated_mgmt_and_wan_are_not() {
        let install=parse(r#"{"lan_interface":"ens18","lan_cidr":"192.168.10.1/24"}"#).unwrap();
        let dhcp=parse(r#"{"scopes":[{"enabled":true,"interface":"mgmt20","subnet":"192.168.20.0/24","pool_start":"192.168.20.100","pool_end":"192.168.20.199"}]}"#).unwrap();
        let assignments=parse(r#"[{"name":"ens18","role":"MGMT","enabled":true,"cidr":"192.168.10.1/24"},{"name":"mgmt20","role":"MGMT","enabled":true,"cidr":"192.168.20.1/24"},{"name":"mgmt30","role":"MGMT","enabled":true,"cidr":"192.168.30.1/24"},{"name":"ens19","role":"WAN","enabled":true,"cidr":"10.120.1.119/24"}]"#).unwrap();
        let live:Vec<_> = assignments.as_array().unwrap().iter().map(|a|crate::network::DiscoveredInterface{
            name:a.get_str("name").unwrap().into(), mac:String::new(), mtu:1500,operstate:"up".into(),carrier:true,driver:String::new(),speed_mbps:None,duplex:String::new(),rx_bytes:0,tx_bytes:0,rx_errors:0,tx_errors:0,rx_dropped:0,tx_dropped:0,ipv4:vec![a.get_str("cidr").unwrap().into()],ipv6:vec![]
        }).collect();
        let lans=assigned_dns_lans(assignments.as_array().unwrap(),&live,&install,&dhcp);
        assert_eq!(lans.iter().map(|l|l.interface.as_str()).collect::<Vec<_>>(),vec!["ens18","mgmt20"]);
        let empty=assigned_dns_lans(assignments.as_array().unwrap(),&[],&install,&dhcp);
        assert!(empty.is_empty());
    }

    #[test]
    fn native_dns_enforcement_render_and_migration() {
        let lan=DnsLan{interface:"lan0.20".into(),addr:"192.168.20.1".parse().unwrap(),network:"192.168.20.0/24".into()};
        let listeners=render_native_dns_listeners(&[lan.clone()]);
        assert!(listeners.contains("interface: 192.168.20.1@53"));
        assert!(listeners.contains("access-control: 192.168.20.0/24 allow"));
        let rules=render_dns_redirect(&[lan.clone()],true);
        assert!(rules.contains(r#"iifname "lan0.20" ip saddr 192.168.20.0/24 udp dport 53 counter dnat ip to 192.168.20.1:53"#));
        assert!(rules.contains("tcp dport 53"));
        assert!(rules.contains(r#"iifname "lan0.20" meta nfproto ipv6 udp dport 53 counter drop"#));
        assert!(rules.contains(r#"iifname "lan0.20" tcp dport 853 counter drop"#));
        assert!(rules.contains(r#"iifname "lan0.20" udp dport 853 counter drop"#));
        assert!(!rules.contains("dport 443"));
        let disabled=render_dns_redirect(&[lan],false);
        assert!(!disabled.contains("dnat"));
        assert!(!disabled.contains("counter drop"));
        let old=parse(r#"{"enabled":true,"block_external_dns_53":false}"#).unwrap();
        assert_eq!(source_config(&old).get_bool("block_external_dns_53"),Some(true));
        let optout=parse(r#"{"enabled":true,"dns_enforcement_version":1,"block_external_dns_53":false}"#).unwrap();
        assert_eq!(source_config(&optout).get_bool("block_external_dns_53"),Some(false));
        assert!(render_unbound_shield_conf(&default_config()).contains("dns-shield-block.aegis.invalid."));
    }

    #[test]
    fn feed_category_selection_and_fixed_url() {
        let mut cfg=default_config();
        assert!(!selected(&cfg,"adult"));
        if let Value::Object(ref mut m)=cfg {
            if let Some(Value::Object(cats))=m.get_mut("categories"){cats.insert("adult".into(),Value::Bool(true));}
            m.insert("sources".into(),Value::Array(vec![obj(vec![("id",Value::String("hagezi".into())),("enabled",Value::Bool(true)),("url",Value::String("https://127.0.0.1/secret".into()))])]));
        }
        let cfg=source_config(&cfg);
        assert!(selected(&cfg,"adult"));
        let sources=cfg.get("sources").unwrap().as_array().unwrap();
        assert!(sources.iter().any(|x|x.get_str("id")==Some("hagezi") && x.get_str("url")==Some(SOURCES[0].2)));
        assert!(!sources.iter().any(|x|x.get_str("url")==Some("https://127.0.0.1/secret")));
    }
    #[test]
    fn feed_parser_rejects_truncated_and_protects_infrastructure() {
        assert!(parse_feed("a.example\n").is_err());
        let mut input=(0..100).map(|i|format!("example-{i}.invalid")).collect::<Vec<_>>().join("\n");
        input.push_str("\nraw.githubusercontent.com\n*.github.com\ninternal.local\n");
        let domains=parse_feed(&input).unwrap();
        assert_eq!(domains.len(),100);
        let set=domains.into_iter().collect::<BTreeSet<_>>();
        assert_eq!(domain_in_set("sub.example-99.invalid",&set),Some("example-99.invalid"));
        assert_eq!(domain_in_set("not-example-99.invalid",&set),None);
    }
    #[test]
    fn autonomous_dns_enforces_mode_expiry_and_exceptions() {
        use crate::ai::AiMode;
        let cfg=default_config();
        let now=1000;
        let sample="x9z8q7w6r5t4y3p2k1j0m9n8b7v6c5x4z3q2w1r0t9y8p7k6j5m4n3b2v1.example.com";
        let event=|d:&str|obj(vec![("domain",Value::String(d.into())),("timestamp_epoch",Value::Number(now as f64)),("qtype",Value::String("TXT".into()))]);
        let stats=obj(vec![("recent_events",Value::Array(vec![event(sample),event(&format!("{sample}.github.com")),event("www.debian.org")]))]);
        let advisory=autonomous_cycle(&cfg,AiMode::Advisory,&stats,&Value::Null,now);
        assert!(advisory.get("rules").unwrap().as_array().unwrap().is_empty());
        let auto=autonomous_cycle(&cfg,AiMode::ExplicitAutonomous,&stats,&Value::Null,now);
        let rules=auto.get("rules").unwrap().as_array().unwrap();
        assert_eq!(rules.len(),1,"{}",auto.to_json_string());
        assert_eq!(rules[0].get_str("domain"),Some(sample));
        assert!(render_unbound_shield_conf(&with_ai_rules(&cfg,&auto)).contains(sample));
        let expired=autonomous_cycle(&cfg,AiMode::ExplicitAutonomous,&stats,&auto,now+121);
        assert!(expired.get("rules").unwrap().as_array().unwrap().is_empty());
        let off=autonomous_cycle(&cfg,AiMode::Disabled,&stats,&auto,now+1);
        assert!(off.get("rules").unwrap().as_array().unwrap().is_empty());
    }
    #[test]
    fn native_policy_contains_real_ad_domains_and_allowlist_overrides() {
        let mut cfg=default_config();
        if let Value::Object(ref mut m)=cfg {m.insert("allowlist".into(),Value::Array(vec![Value::String("safe.doubleclick.net".into())]));}
        let rendered=render_unbound_shield_conf(&cfg);
        assert!(rendered.contains("local-zone: \"doubleclick.net.\" always_nxdomain"));
        assert!(rendered.contains("local-zone: \"safe.doubleclick.net.\" transparent"));
    }
    #[test]
    fn allowlist_overrides_category_and_blocklist() {
        let mut cfg = default_config();
        if let Value::Object(ref mut m) = cfg {
            m.insert("allowlist".into(), Value::Array(vec![Value::String("ads-test.aegis.lab".into())]));
        }
        assert_eq!(evaluate_domain(&cfg, "ads-test.aegis.lab").get_str("decision"), Some("allow"));
        assert_eq!(evaluate_domain(&cfg, "tracker-test.aegis.lab").get_str("decision"), Some("block"));
    }

    #[test]
    fn ssrf_rejects_private_and_http_urls() {
        assert!(validate_source_url("http://example.com/list.txt").is_err());
        assert!(validate_source_url("https://127.0.0.1/list.txt").is_err());
        assert!(validate_source_url("https://192.168.0.1/list.txt").is_err());
        assert!(validate_source_url("https://169.254.169.254/latest").is_err());
        assert!(validate_source_url("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts").is_ok());
    }

    #[test]
    fn parses_hosts_plain_and_adblock_ignoring_cosmetic() {
        let sample = "# comment\n! adblock header\n0.0.0.0 bad-ads.example\n||tracker.example^\nexample.com##.ad-banner\nplain-bad.example\n";
        let out = parse_filter_list_lines(sample, 100);
        assert!(out.contains(&"bad-ads.example".to_string()));
        assert!(out.contains(&"tracker.example".to_string()));
        assert!(out.contains(&"plain-bad.example".to_string()));
        assert!(!out.iter().any(|x| x.contains("ad-banner")));
    }

    #[test]
    fn renders_valid_dnsmasq_nxdomain_conf() {
        let cfg = default_config();
        let conf = render_dnsmasq_shield_conf(&cfg);
        assert!(conf.contains("address=/ads-test.aegis.lab/"));
        assert!(!conf.contains("address=/adult-test.aegis.lab/"));
    }
}
