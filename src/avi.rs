//! Read-only & remediable Debian vulnerability correlation (AEGIS Vulnerability Intelligence).
//! Missing, stale, or invalid data never implies absence of vulnerabilities.
use crate::json::{self, obj, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::Path,
    process::Command,
};

const SNAPSHOT: &str = "/var/lib/aegis/avi/advisories.json";
const ACCEPTED_RISK_PATH: &str = "/var/lib/aegis/avi/accepted_risk.json";
const CONNECTORS_PATH: &str = "/var/lib/aegis/avi/connectors.json";
const MAX_AGE: u64 = 86400 * 2;
fn string(s: &str) -> Value {
    Value::String(s.into())
}

fn compare(installed: &str, fixed: &str) -> Option<bool> {
    let valid = |v: &str| {
        !v.is_empty()
            && v.len() <= 256
            && v.as_bytes()[0].is_ascii_digit()
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+~:".contains(&b))
    };
    if !valid(installed) || !valid(fixed) {
        return None;
    }
    match Command::new("dpkg")
        .args(["--compare-versions", installed, "lt", fixed])
        .status()
        .ok()?
        .code()?
    {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

fn inventory() -> Result<BTreeMap<String, Vec<(String, String)>>, String> {
    let output = Command::new("dpkg-query")
        .env("LC_ALL", "C")
        .args([
            "-W",
            "-f=${binary:Package}\t${db:Status-Status}\t${db:Status-Eflag}\t${source:Package}\t${source:Version}\n",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err("dpkg-query inventory failed".into());
    }
    let raw = String::from_utf8(output.stdout).map_err(|e| e.to_string())?;
    let mut result = BTreeMap::<String, Vec<(String, String)>>::new();
    for line in raw.lines() {
        let f: Vec<_> = line.split('\t').collect();
        if f.len() == 5
            && f[1] == "installed"
            && f[2] == "ok"
            && !f[3].is_empty()
            && !f[4].is_empty()
        {
            result
                .entry(f[3].into())
                .or_default()
                .push((f[0].into(), f[4].into()));
        }
    }
    Ok(result)
}

fn unavailable(reason: &str) -> Value {
    obj(vec![
        ("status", string("unavailable")),
        ("freshness", string("unavailable")),
        ("reason", string(reason)),
        ("unique_cves", Value::Number(0.0)),
        ("total", Value::Number(0.0)),
        ("findings", Value::Array(vec![])),
    ])
}

fn load_snapshot(path: &Path) -> Result<Value, String> {
    let file = fs::File::open(path).map_err(|_| "snapshot_missing".to_string())?;
    let meta = file.metadata().map_err(|_| "snapshot_invalid".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err("snapshot_permissions".into());
        }
    }
    if !meta.is_file() || meta.len() > json::MAX_JSON_BYTES as u64 {
        return Err("snapshot_invalid".into());
    }
    let mut raw = String::new();
    file.take(json::MAX_JSON_BYTES as u64 + 1)
        .read_to_string(&mut raw)
        .map_err(|_| "snapshot_invalid".to_string())?;
    json::parse(&raw).map_err(|_| "snapshot_invalid".to_string())
}

pub fn load_accepted_risks(path: &Path) -> BTreeSet<String> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| json::parse(&s).ok())
        .and_then(|v| v.as_array().map(|a| a.to_vec()))
        .map(|arr| {
            arr.into_iter()
                .filter_map(|x| x.get_str("cve").map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn write_private_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

pub fn accept_risk(path: &Path, cve: &str, reason: &str, actor: &str) -> Result<(), String> {
    if !cve.starts_with("CVE-") || cve.len() > 32 {
        return Err("invalid CVE identifier".into());
    }
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let mut items = fs::read_to_string(path)
        .ok()
        .and_then(|s| json::parse(&s).ok())
        .and_then(|v| v.as_array().map(|a| a.to_vec()))
        .unwrap_or_default();
    items.retain(|x| x.get_str("cve") != Some(cve));
    items.push(obj(vec![
        ("cve", string(cve)),
        ("reason", string(reason)),
        ("accepted_by", string(actor)),
        ("accepted_at", Value::Number(crate::auth::now_epoch() as f64)),
    ]));
    write_private_atomic(path, Value::Array(items).to_json_string().as_bytes())
}

pub fn default_connectors() -> Value {
    Value::Array(vec![
        obj(vec![("id", string("debian-security-tracker")), ("name", string("Debian Security Tracker")), ("enabled", Value::Bool(true)), ("authoritative", Value::Bool(true)), ("url", string("https://security-tracker.debian.org/tracker/data/json")), ("cache_ttl_secs", Value::Number(43200.0))]),
        obj(vec![("id", string("debian-dsa")), ("name", string("Debian Security Advisories (DSA)")), ("enabled", Value::Bool(true)), ("authoritative", Value::Bool(true)), ("url", string("https://www.debian.org/security/")), ("cache_ttl_secs", Value::Number(43200.0))]),
        obj(vec![("id", string("nist-nvd")), ("name", string("NIST NVD")), ("enabled", Value::Bool(false)), ("authoritative", Value::Bool(false)), ("url", string("https://services.nvd.nist.gov/rest/json/cves/2.0")), ("cache_ttl_secs", Value::Number(86400.0))]),
        obj(vec![("id", string("cisa-kev")), ("name", string("CISA Known Exploited Vulnerabilities")), ("enabled", Value::Bool(false)), ("authoritative", Value::Bool(false)), ("url", string("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")), ("cache_ttl_secs", Value::Number(86400.0))]),
        obj(vec![("id", string("first-epss")), ("name", string("FIRST EPSS")), ("enabled", Value::Bool(false)), ("authoritative", Value::Bool(false)), ("url", string("https://api.first.org/data/v1/epss")), ("cache_ttl_secs", Value::Number(86400.0))]),
        obj(vec![("id", string("osv")), ("name", string("OSV.dev")), ("enabled", Value::Bool(false)), ("authoritative", Value::Bool(false)), ("url", string("https://api.osv.dev/v1/query")), ("cache_ttl_secs", Value::Number(86400.0))]),
        obj(vec![("id", string("ghsa")), ("name", string("GitHub Security Advisories")), ("enabled", Value::Bool(false)), ("authoritative", Value::Bool(false)), ("url", string("https://api.github.com/advisories")), ("cache_ttl_secs", Value::Number(86400.0))]),
    ])
}

pub fn load_connectors(path: &Path) -> Value {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| json::parse(&s).ok())
        .filter(|v| v.as_array().is_some())
        .unwrap_or_else(default_connectors)
}

pub fn save_connectors(path: &Path, val: &Value) -> Result<(), String> {
    if val.as_array().is_none() {
        return Err("connectors must be a JSON array".into());
    }
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    write_private_atomic(path, val.to_json_string().as_bytes())
}

pub fn findings() -> Value {
    findings_query(1, 500, None, None, None)
}

pub fn findings_query(
    page: usize,
    limit: usize,
    search: Option<&str>,
    state_filter: Option<&str>,
    severity_filter: Option<&str>,
) -> Value {
    let os = fs::read_to_string("/etc/os-release").unwrap_or_default();
    if !os.lines().any(|l| l == "ID=debian" || l == "ID=\"debian\"") {
        return unavailable("unsupported_os");
    }
    let suite = os
        .lines()
        .find_map(|l| l.strip_prefix("VERSION_CODENAME="))
        .unwrap_or("")
        .trim_matches('"');
    let snap = match load_snapshot(Path::new(SNAPSHOT)) {
        Ok(v) => v,
        Err(e) => return unavailable(&e),
    };
    if suite.is_empty()
        || snap.get_str("suite") != Some(suite)
        || snap.get_str("origin") != Some("https://security-tracker.debian.org/tracker/data/json")
    {
        return unavailable("snapshot_scope_mismatch");
    }
    let now = crate::auth::now_epoch();
    let Some(retrieved) = snap.get_u64("retrieved_at") else {
        return unavailable("snapshot_invalid");
    };
    if retrieved > now {
        return unavailable("snapshot_invalid");
    }
    let Some(records) = snap.get("advisories").and_then(Value::as_array) else {
        return unavailable("snapshot_invalid");
    };
    let packages = match inventory() {
        Ok(v) => v,
        Err(_) => return unavailable("inventory_failed"),
    };
    let is_stale = now - retrieved > MAX_AGE;
    let accepted = load_accepted_risks(Path::new(ACCEPTED_RISK_PATH));
    let mut rows = Vec::new();
    let mut cache = BTreeMap::new();
    let mut seen_pairs = BTreeSet::new();
    let mut unique_cves = BTreeSet::new();
    let mut sev_counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut state_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut kernel_cves = 0u64;
    let mut fix_avail_cves = 0u64;

    let q_lower = search.unwrap_or("").trim().to_lowercase();
    let st_filter = state_filter.unwrap_or("").trim().to_uppercase();
    let sv_filter = severity_filter.unwrap_or("").trim().to_lowercase();

    for a in records {
        let (Some(cve), Some(source), Some(status)) =
            (a.get_str("cve"), a.get_str("source"), a.get_str("status"))
        else {
            return unavailable("snapshot_invalid");
        };
        if !cve.starts_with("CVE-")
            || cve.len() > 32
            || !cve[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
        {
            return unavailable("snapshot_invalid");
        }
        let Some(installed) = packages.get(source) else {
            continue;
        };
        let fixed = a.get_str("fixed_version").unwrap_or("");
        let severity = a.get_str("severity").unwrap_or("unknown").to_lowercase();
        let sev_norm = match severity.as_str() {
            "critical" => "critical",
            "high" => "high",
            "medium" => "medium",
            "low" => "low",
            _ => "unknown",
        };
        let urgency = a.get_str("urgency").unwrap_or("");
        let kev = a.get_bool("kev").unwrap_or(false);

        for (binary, version) in installed {
            if !seen_pairs.insert((cve.to_string(), binary.clone())) {
                continue;
            }
            let raw_state = if accepted.contains(cve) {
                "ACCEPTED_RISK"
            } else if is_stale {
                "STALE"
            } else {
                match status {
                    "open" => "AFFECTED",
                    "undetermined" => "UNDER_INVESTIGATION",
                    "resolved" if fixed == "0" => "NOT_AFFECTED",
                    "resolved" => match *cache
                        .entry((version.clone(), fixed.to_string()))
                        .or_insert_with(|| compare(version, fixed))
                    {
                        Some(true) => {
                            if !fixed.is_empty() { "FIX_AVAILABLE" } else { "AFFECTED" }
                        }
                        Some(false) => "FIXED",
                        None => "UNKNOWN",
                    },
                    _ => "UNKNOWN",
                }
            };

            *state_counts.entry(raw_state.to_string()).or_insert(0) += 1;
            if matches!(raw_state, "AFFECTED" | "FIX_AVAILABLE" | "UNDER_INVESTIGATION" | "STALE") {
                if unique_cves.insert(cve.to_string()) {
                    *sev_counts.entry(sev_norm).or_insert(0) += 1;
                    if source.starts_with("linux") || binary.starts_with("linux-image") {
                        kernel_cves += 1;
                    }
                    if raw_state == "FIX_AVAILABLE" {
                        fix_avail_cves += 1;
                    }
                }
            }

            if !q_lower.is_empty()
                && !cve.to_lowercase().contains(&q_lower)
                && !source.to_lowercase().contains(&q_lower)
                && !binary.to_lowercase().contains(&q_lower)
            {
                continue;
            }
            if !st_filter.is_empty() && st_filter != "ALL" && raw_state != st_filter {
                continue;
            }
            if !sv_filter.is_empty() && sv_filter != "all" && sev_norm != sv_filter {
                continue;
            }

            let remediation = match raw_state {
                "FIX_AVAILABLE" => format!("Upgrade {binary} to >= {fixed}"),
                "AFFECTED" => "Monitor Debian Security Tracker; no fixed version in suite yet".into(),
                "ACCEPTED_RISK" => "Risk accepted by administrator".into(),
                "FIXED" => "Installed version includes fix".into(),
                "NOT_AFFECTED" => "Package marked not affected".into(),
                "STALE" => "Refresh vulnerability snapshot before remediation".into(),
                _ => "Manual review required".into(),
            };

            rows.push(obj(vec![
                ("cve", string(cve)),
                ("source", string(source)),
                ("package", string(binary)),
                ("installed_version", string(version)),
                ("fixed_version", string(fixed)),
                ("state", string(raw_state)),
                ("severity", string(sev_norm)),
                ("severity_source", string(if urgency.is_empty() { "debian-security-tracker" } else { urgency })),
                ("advisory_ref", string(&format!("https://security-tracker.debian.org/tracker/{cve}"))),
                ("detection_date", Value::Number(retrieved as f64)),
                ("kev", Value::Bool(kev)),
                ("recommended_remediation", string(&remediation)),
            ]));
        }
    }

    let total = rows.len();
    let lim = limit.clamp(1, 500);
    let pg = page.max(1);
    let start = (pg - 1).saturating_mul(lim).min(total);
    let end = (start + lim).min(total);
    let truncated = total > end || (pg == 1 && total > lim);
    let page_rows = rows[start..end].to_vec();

    let state_map = Value::Object(
        state_counts
            .into_iter()
            .map(|(k, v)| (k, Value::Number(v as f64)))
            .collect(),
    );

    obj(vec![
        ("status", string(if is_stale { "stale" } else { "snapshot" })),
        ("freshness", string(if is_stale { "stale" } else { "fresh" })),
        ("age_seconds", Value::Number(now.saturating_sub(retrieved) as f64)),
        ("origin", snap.get("origin").cloned().unwrap_or(Value::Null)),
        ("retrieved_at", Value::Number(retrieved as f64)),
        ("suite", string(suite)),
        ("page", Value::Number(pg as f64)),
        ("limit", Value::Number(lim as f64)),
        ("total", Value::Number(total as f64)),
        ("unique_cves", Value::Number(unique_cves.len() as f64)),
        ("kernel_cves", Value::Number(kernel_cves as f64)),
        ("fix_available_cves", Value::Number(fix_avail_cves as f64)),
        ("severity_counts", obj(vec![
            ("critical", Value::Number(*sev_counts.get("critical").unwrap_or(&0) as f64)),
            ("high", Value::Number(*sev_counts.get("high").unwrap_or(&0) as f64)),
            ("medium", Value::Number(*sev_counts.get("medium").unwrap_or(&0) as f64)),
            ("low", Value::Number(*sev_counts.get("low").unwrap_or(&0) as f64)),
            ("unknown", Value::Number(*sev_counts.get("unknown").unwrap_or(&0) as f64)),
        ])),
        ("state_counts", state_map),
        ("truncated", Value::Bool(truncated)),
        ("findings", Value::Array(page_rows)),
    ])
}

pub fn remediation_plan() -> Value {
    let f = findings_query(1, 500, None, Some("FIX_AVAILABLE"), None);
    let rows = f.get("findings").and_then(Value::as_array).map(|a| a.to_vec()).unwrap_or_default();
    let mut pkgs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in &rows {
        if let (Some(pkg), Some(cve)) = (r.get_str("package"), r.get_str("cve")) {
            pkgs.entry(pkg.to_string()).or_default().push(cve.to_string());
        }
    }
    let plan: Vec<Value> = pkgs
        .into_iter()
        .map(|(pkg, cves)| {
            let is_kernel = pkg.starts_with("linux-image");
            obj(vec![
                ("package", string(&pkg)),
                ("cve_count", Value::Number(cves.len() as f64)),
                ("cves", Value::Array(cves.into_iter().map(|c| string(&c)).collect())),
                ("reboot_likely", Value::Bool(is_kernel)),
                ("action", string("upgrade")),
            ])
        })
        .collect();
    obj(vec![
        ("status", f.get("status").cloned().unwrap_or_else(|| string("unavailable"))),
        ("packages_to_upgrade", Value::Number(plan.len() as f64)),
        ("plan", Value::Array(plan)),
    ])
}

pub fn ai_analyze_question(question: &str) -> Value {
    let summary = findings_query(1, 100, None, None, None);
    let status = summary.get_str("status").unwrap_or("unavailable");
    if status == "unavailable" {
        return obj(vec![
            ("grounded", Value::Bool(true)),
            ("status", string("unavailable")),
            ("answer", string("Vulnerability intelligence snapshot is currently unavailable. Import or refresh the Debian Security Tracker snapshot before requesting vulnerability analysis.")),
        ]);
    }
    let unique = summary.get_u64("unique_cves").unwrap_or(0);
    let fix_avail = summary.get_u64("fix_available_cves").unwrap_or(0);
    let kernel_cves = summary.get_u64("kernel_cves").unwrap_or(0);
    let suite = summary.get_str("suite").unwrap_or("unknown");
    let q = question.to_lowercase();
    let answer = if q.contains("kernel") {
        format!("Verified AVI correlation on Debian {suite}: {kernel_cves} unique kernel CVE(s) currently correlate with installed linux packages. Use System -> Kernel Management to verify compatible updates and preserve the recovery kernel.")
    } else if q.contains("remediat") || q.contains("order") || q.contains("urgent") {
        let plan = remediation_plan();
        let pkg_cnt = plan.get_u64("packages_to_upgrade").unwrap_or(0);
        format!("Verified AVI correlation on Debian {suite}: {unique} unique active CVE(s), {fix_avail} with fixes available across {pkg_cnt} Debian package(s). Recommended order: (1) simulate security-only upgrades, (2) upgrade network-facing daemons first, (3) upgrade kernel packages last with recovery kernel preserved.")
    } else {
        format!("Verified AVI snapshot ({status}, suite={suite}): {unique} unique active CVE(s) correlated against installed packages ({fix_avail} with available fixes, {kernel_cves} kernel-related). All findings are grounded in local dpkg inventory and Debian Security Tracker data.")
    };
    obj(vec![
        ("grounded", Value::Bool(true)),
        ("status", string(status)),
        ("unique_cves", Value::Number(unique as f64)),
        ("fix_available_cves", Value::Number(fix_avail as f64)),
        ("kernel_cves", Value::Number(kernel_cves as f64)),
        ("answer", string(&answer)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn debian_versions() {
        assert_eq!(compare("1:2.0-1", "2:1.0-1"), Some(true));
        assert_eq!(compare("2.0~rc1-1", "2.0-1"), Some(true));
        assert_eq!(compare("2.0-1+deb13u2", "2.0-1+deb13u1"), Some(false));
        assert_eq!(compare("bad", "2.0-1"), None);
    }
    #[test]
    fn missing_snapshot_is_not_clean() {
        assert_eq!(unavailable("snapshot_missing").get_str("status"), Some("unavailable"));
        assert!(load_snapshot(Path::new("/nonexistent/aegis-avi.json")).is_err());
    }
    #[test]
    fn accepted_risk_and_connectors_persist() {
        let dir = std::env::temp_dir().join(format!("aegis-avi-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rp = dir.join("accepted_risk.json");
        accept_risk(&rp, "CVE-2026-0001", "Mitigated by nftables", "admin").unwrap();
        let set = load_accepted_risks(&rp);
        assert!(set.contains("CVE-2026-0001"));

        let cp = dir.join("connectors.json");
        let defs = load_connectors(&cp);
        assert_eq!(defs.as_array().map(|a| a.len()), Some(7));
        save_connectors(&cp, &defs).unwrap();
        assert!(cp.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
