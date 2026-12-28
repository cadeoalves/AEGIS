//! AEGIS Protocol (AGP v1.0) — versioned JSON-over-HTTPS message semantics,
//! capability negotiation, strict schema validation, SemVer comparison,
//! replay protection, structured error codes, and channel management.
//!
//! Security boundary: AGP v1.0 NEVER carries arbitrary remote shell commands.
//! Privileged actions (`INSTALL`, `COMMIT`, `ROLLBACK`) are always authorized
//! and executed locally by `aegis-updater`.

use crate::auth::now_epoch;
use crate::json::{self, obj, Value};
use std::collections::BTreeSet;
use std::fmt;

pub const AGP_PROTOCOL: &str = "AGP";
pub const AGP_VERSION: &str = "1.2";
pub const MAX_AGP_BYTES: usize = 128 * 1024;
pub const MAX_TIMESTAMP_SKEW_SECS: u64 = 300;

pub const CHANNELS: &[&str] = &[
    "nightly", "alpha", "beta", "rc", "stable", "lts", "security",
];

pub const DEFAULT_CAPABILITIES: &[&str] = &[
    "signed-manifest",
    "signed-artifacts",
    "ed25519-tuf",
    "transactional-update",
    "rollback",
    "range-download",
    "offline-agp-bundle",
    "modular-components",
    "cluster-agp-v1.1",
    "quantum-ready-agp-v1.2",
    "hybrid-x25519-mlkem768",
    "hybrid-ed25519-mldsa65",
];

/// Reserved extension namespaces for future evolution (strictly isolated from update channel).
pub const RESERVED_EXTENSIONS: &[&str] = &[
    "agp.policy",
    "agp.telemetry.optin",
    "agp.threat-intel",
    "agp.endpoint",
    "agp.xdr",
];

/// AGP v1.1 Cluster namespace operations (strictly isolated from update channel).
/// Never carries arbitrary remote shell commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterMessageType {
    Hello,
    Join,
    Approve,
    Leave,
    Heartbeat,
    Status,
    Health,
    Vote,
    Leader,
    Sync,
    Config,
    State,
    Failover,
    Fence,
    Recover,
    Upgrade,
    Error,
}

impl ClusterMessageType {
    pub fn as_str(self) -> &'static str {
        match self {
            ClusterMessageType::Hello => "AGP_CLUSTER_HELLO",
            ClusterMessageType::Join => "AGP_CLUSTER_JOIN",
            ClusterMessageType::Approve => "AGP_CLUSTER_APPROVE",
            ClusterMessageType::Leave => "AGP_CLUSTER_LEAVE",
            ClusterMessageType::Heartbeat => "AGP_CLUSTER_HEARTBEAT",
            ClusterMessageType::Status => "AGP_CLUSTER_STATUS",
            ClusterMessageType::Health => "AGP_CLUSTER_HEALTH",
            ClusterMessageType::Vote => "AGP_CLUSTER_VOTE",
            ClusterMessageType::Leader => "AGP_CLUSTER_LEADER",
            ClusterMessageType::Sync => "AGP_CLUSTER_SYNC",
            ClusterMessageType::Config => "AGP_CLUSTER_CONFIG",
            ClusterMessageType::State => "AGP_CLUSTER_STATE",
            ClusterMessageType::Failover => "AGP_CLUSTER_FAILOVER",
            ClusterMessageType::Fence => "AGP_CLUSTER_FENCE",
            ClusterMessageType::Recover => "AGP_CLUSTER_RECOVER",
            ClusterMessageType::Upgrade => "AGP_CLUSTER_UPGRADE",
            ClusterMessageType::Error => "AGP_CLUSTER_ERROR",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "AGP_CLUSTER_HELLO" => Some(ClusterMessageType::Hello),
            "AGP_CLUSTER_JOIN" => Some(ClusterMessageType::Join),
            "AGP_CLUSTER_APPROVE" => Some(ClusterMessageType::Approve),
            "AGP_CLUSTER_LEAVE" => Some(ClusterMessageType::Leave),
            "AGP_CLUSTER_HEARTBEAT" => Some(ClusterMessageType::Heartbeat),
            "AGP_CLUSTER_STATUS" => Some(ClusterMessageType::Status),
            "AGP_CLUSTER_HEALTH" => Some(ClusterMessageType::Health),
            "AGP_CLUSTER_VOTE" => Some(ClusterMessageType::Vote),
            "AGP_CLUSTER_LEADER" => Some(ClusterMessageType::Leader),
            "AGP_CLUSTER_SYNC" => Some(ClusterMessageType::Sync),
            "AGP_CLUSTER_CONFIG" => Some(ClusterMessageType::Config),
            "AGP_CLUSTER_STATE" => Some(ClusterMessageType::State),
            "AGP_CLUSTER_FAILOVER" => Some(ClusterMessageType::Failover),
            "AGP_CLUSTER_FENCE" => Some(ClusterMessageType::Fence),
            "AGP_CLUSTER_RECOVER" => Some(ClusterMessageType::Recover),
            "AGP_CLUSTER_UPGRADE" => Some(ClusterMessageType::Upgrade),
            "AGP_CLUSTER_ERROR" => Some(ClusterMessageType::Error),
            _ => None,
        }
    }
}

/// AGP v1.1 Cluster message envelope (`namespace = "cluster"`).
#[derive(Debug, Clone)]
pub struct ClusterEnvelope {
    pub protocol: String,
    pub protocol_version: String,
    pub namespace: String,
    pub message_type: ClusterMessageType,
    pub cluster_id: String,
    pub node_id: String,
    pub sequence: u64,
    pub term: u64,
    pub auth_token: String,
    pub payload: Value,
}

impl ClusterEnvelope {
    pub fn new(
        message_type: ClusterMessageType,
        cluster_id: impl Into<String>,
        node_id: impl Into<String>,
        sequence: u64,
        term: u64,
        auth_token: impl Into<String>,
        payload: Value,
    ) -> Self {
        Self {
            protocol: AGP_PROTOCOL.into(),
            protocol_version: AGP_VERSION.into(),
            namespace: "cluster".into(),
            message_type,
            cluster_id: cluster_id.into(),
            node_id: node_id.into(),
            sequence,
            term,
            auth_token: auth_token.into(),
            payload,
        }
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("protocol", Value::String(self.protocol.clone())),
            ("protocol_version", Value::String(self.protocol_version.clone())),
            ("namespace", Value::String(self.namespace.clone())),
            ("message_type", Value::String(self.message_type.as_str().into())),
            ("cluster_id", Value::String(self.cluster_id.clone())),
            ("node_id", Value::String(self.node_id.clone())),
            ("sequence", Value::Number(self.sequence as f64)),
            ("term", Value::Number(self.term as f64)),
            ("auth_token", Value::String(self.auth_token.clone())),
            ("payload", self.payload.clone()),
        ])
    }

    pub fn parse_and_validate(raw: &str) -> Result<Self, AgpError> {
        if raw.len() > MAX_AGP_BYTES {
            return Err(AgpError::new("AGP001", "cluster message exceeds max size", false));
        }
        let v = json::parse(raw)
            .map_err(|e| AgpError::new("AGP002", format!("malformed cluster JSON: {e}"), false))?;
        if v.get_str("protocol") != Some(AGP_PROTOCOL) {
            return Err(AgpError::new("AGP003", "invalid protocol (expected AGP)", false));
        }
        let ver = v.get_str("protocol_version").unwrap_or("");
        if !is_compatible_protocol_version(ver) || ver == "1.0" {
            return Err(AgpError::new(
                "AGP004",
                format!("cluster namespace requires AGP >= 1.1 (got '{ver}')"),
                false,
            ));
        }
        if v.get_str("namespace") != Some("cluster") {
            return Err(AgpError::new("AGP003", "invalid namespace (expected 'cluster')", false));
        }
        let mtype = v
            .get_str("message_type")
            .and_then(ClusterMessageType::parse)
            .ok_or_else(|| AgpError::new("AGP005", "unknown or forbidden cluster message_type", false))?;
        let is_id = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        };
        let cluster_id = v
            .get_str("cluster_id")
            .filter(|s| is_id(s))
            .ok_or_else(|| AgpError::new("AGP006", "missing or invalid cluster_id", false))?;
        let node_id = v
            .get_str("node_id")
            .filter(|s| is_id(s))
            .ok_or_else(|| AgpError::new("AGP006", "missing or invalid node_id", false))?;
        let sequence = v
            .get_u64("sequence")
            .ok_or_else(|| AgpError::new("AGP006", "missing or invalid sequence", false))?;
        let term = v
            .get_u64("term")
            .ok_or_else(|| AgpError::new("AGP006", "missing or invalid term", false))?;
        let auth_token = v.get_str("auth_token").unwrap_or("").to_string();
        let payload = v.get("payload").cloned().unwrap_or_else(|| obj(vec![]));
        Ok(Self {
            protocol: AGP_PROTOCOL.into(),
            protocol_version: ver.into(),
            namespace: "cluster".into(),
            message_type: mtype,
            cluster_id: cluster_id.into(),
            node_id: node_id.into(),
            sequence,
            term,
            auth_token,
            payload,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgpMessageType {
    Hello,
    Capabilities,
    Version,
    UpdateCheck,
    Manifest,
    Download,
    Verify,
    Stage,
    Install,
    Health,
    Commit,
    Rollback,
    Status,
    Error,
}

impl AgpMessageType {
    pub fn as_str(self) -> &'static str {
        match self {
            AgpMessageType::Hello => "AGP_HELLO",
            AgpMessageType::Capabilities => "AGP_CAPABILITIES",
            AgpMessageType::Version => "AGP_VERSION",
            AgpMessageType::UpdateCheck => "AGP_UPDATE_CHECK",
            AgpMessageType::Manifest => "AGP_MANIFEST",
            AgpMessageType::Download => "AGP_DOWNLOAD",
            AgpMessageType::Verify => "AGP_VERIFY",
            AgpMessageType::Stage => "AGP_STAGE",
            AgpMessageType::Install => "AGP_INSTALL",
            AgpMessageType::Health => "AGP_HEALTH",
            AgpMessageType::Commit => "AGP_COMMIT",
            AgpMessageType::Rollback => "AGP_ROLLBACK",
            AgpMessageType::Status => "AGP_STATUS",
            AgpMessageType::Error => "AGP_ERROR",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "AGP_HELLO" => Some(AgpMessageType::Hello),
            "AGP_CAPABILITIES" => Some(AgpMessageType::Capabilities),
            "AGP_VERSION" => Some(AgpMessageType::Version),
            "AGP_UPDATE_CHECK" => Some(AgpMessageType::UpdateCheck),
            "AGP_MANIFEST" => Some(AgpMessageType::Manifest),
            "AGP_DOWNLOAD" => Some(AgpMessageType::Download),
            "AGP_VERIFY" => Some(AgpMessageType::Verify),
            "AGP_STAGE" => Some(AgpMessageType::Stage),
            "AGP_INSTALL" => Some(AgpMessageType::Install),
            "AGP_HEALTH" => Some(AgpMessageType::Health),
            "AGP_COMMIT" => Some(AgpMessageType::Commit),
            "AGP_ROLLBACK" => Some(AgpMessageType::Rollback),
            "AGP_STATUS" => Some(AgpMessageType::Status),
            "AGP_ERROR" => Some(AgpMessageType::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgpError {
    pub code: &'static str,
    pub message: String,
    pub retryable: bool,
}

impl AgpError {
    pub fn new(code: &'static str, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code,
            message: message.into(),
            retryable,
        }
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("code", Value::String(self.code.into())),
            ("message", Value::String(self.message.clone())),
            ("retryable", Value::Bool(self.retryable)),
        ])
    }
}

impl fmt::Display for AgpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

#[derive(Debug, Clone)]
pub struct AgpEnvelope {
    pub protocol: String,
    pub protocol_version: String,
    pub message_type: AgpMessageType,
    pub request_id: String,
    pub timestamp: String,
    pub payload: Value,
}

impl AgpEnvelope {
    pub fn new(message_type: AgpMessageType, request_id: impl Into<String>, payload: Value) -> Self {
        Self {
            protocol: AGP_PROTOCOL.into(),
            protocol_version: AGP_VERSION.into(),
            message_type,
            request_id: request_id.into(),
            timestamp: format!("{}", now_epoch()),
            payload,
        }
    }

    pub fn error(request_id: impl Into<String>, err: &AgpError) -> Self {
        Self::new(AgpMessageType::Error, request_id, err.to_json())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("protocol", Value::String(self.protocol.clone())),
            ("protocol_version", Value::String(self.protocol_version.clone())),
            ("message_type", Value::String(self.message_type.as_str().into())),
            ("request_id", Value::String(self.request_id.clone())),
            ("timestamp", Value::String(self.timestamp.clone())),
            ("payload", self.payload.clone()),
        ])
    }

    /// Strictly validate incoming AGP JSON message.
    pub fn parse_and_validate(raw: &str) -> Result<Self, AgpError> {
        if raw.len() > MAX_AGP_BYTES {
            return Err(AgpError::new(
                "AGP001",
                format!("message exceeds max size {MAX_AGP_BYTES} bytes"),
                false,
            ));
        }
        let val = json::parse(raw)
            .map_err(|e| AgpError::new("AGP002", format!("malformed JSON: {e}"), false))?;
        let protocol = val
            .get_str("protocol")
            .ok_or_else(|| AgpError::new("AGP003", "missing 'protocol' field", false))?;
        if protocol != AGP_PROTOCOL {
            return Err(AgpError::new(
                "AGP003",
                format!("unsupported protocol '{protocol}' (expected AGP)"),
                false,
            ));
        }
        let proto_ver = val
            .get_str("protocol_version")
            .ok_or_else(|| AgpError::new("AGP004", "missing 'protocol_version'", false))?;
        if !is_compatible_protocol_version(proto_ver) {
            return Err(AgpError::new(
                "AGP004",
                format!("incompatible protocol_version '{proto_ver}' (server supports {AGP_VERSION})"),
                false,
            ));
        }
        let mtype_str = val
            .get_str("message_type")
            .ok_or_else(|| AgpError::new("AGP005", "missing 'message_type'", false))?;
        let message_type = AgpMessageType::parse(mtype_str).ok_or_else(|| {
            AgpError::new(
                "AGP005",
                format!("unknown or forbidden message_type '{mtype_str}'"),
                false,
            )
        })?;
        let request_id = val
            .get_str("request_id")
            .filter(|s| !s.is_empty() && s.len() <= 96 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
            .ok_or_else(|| AgpError::new("AGP006", "missing or invalid 'request_id'", false))?;
        let timestamp = val
            .get_str("timestamp")
            .filter(|s| !s.is_empty() && s.len() <= 40)
            .ok_or_else(|| AgpError::new("AGP006", "missing or invalid 'timestamp'", false))?;
        let payload = val.get("payload").cloned().unwrap_or_else(|| obj(vec![]));
        Ok(Self {
            protocol: protocol.into(),
            protocol_version: proto_ver.into(),
            message_type,
            request_id: request_id.into(),
            timestamp: timestamp.into(),
            payload,
        })
    }
}

/// Strict version negotiation: rejects older major versions (downgrade protection).
pub fn is_compatible_protocol_version(client_ver: &str) -> bool {
    let Some((maj, min)) = client_ver.split_once('.') else {
        return false;
    };
    maj == "1" && min.parse::<u32>().map(|m| m <= 9).unwrap_or(false)
}

pub fn is_valid_channel(ch: &str) -> bool {
    CHANNELS.contains(&ch)
}

/// SemVer 2.0.0 representation (`major.minor.patch[-prerelease]`).
/// Properly orders `0.4.0-beta.1 < 0.4.0-beta.2 < 0.4.0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre_release: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, if p.is_empty() { None } else { Some(p.to_string()) }),
            None => (s, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self { major, minor, patch, pre_release: pre })
    }
}

fn cmp_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let mut ai = a.split('.');
    let mut bi = b.split('.');
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x == y => continue,
            (Some(x), Some(y)) => match (x.parse::<u64>(), y.parse::<u64>()) {
                (Ok(nx), Ok(ny)) => return nx.cmp(&ny),
                (Ok(_), Err(_)) => return Ordering::Less,
                (Err(_), Ok(_)) => return Ordering::Greater,
                (Err(_), Err(_)) => return x.cmp(y),
            },
        }
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)) {
            Ordering::Equal => match (&self.pre_release, &other.pre_release) {
                (None, None) => Ordering::Equal,
                (Some(_), None) => Ordering::Less,    // 0.4.0-beta.2 < 0.4.0
                (None, Some(_)) => Ordering::Greater, // 0.4.0 > 0.4.0-beta.2
                (Some(a), Some(b)) => cmp_prerelease(a, b),
            },
            ord => ord,
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pre_release {
            Some(p) => write!(f, "{}.{}.{}-{p}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

/// A stable online channel may only offer a signed stable, non-prerelease manifest.
pub fn check_online_release_channel(selected: &str, manifest_channel: &str, version: &str) -> Result<(), String> {
    let v = SemVer::parse(version).ok_or("invalid release version")?;
    if !is_valid_channel(selected) || !is_valid_channel(manifest_channel) {
        return Err("invalid release channel".into());
    }
    if selected == "stable" && (manifest_channel != "stable" || v.pre_release.is_some() || version.ends_with('-')) {
        return Err("stable channel cannot install experimental releases".into());
    }
    Ok(())
}

/// Enforce monotonic version updates unless downgrade is explicitly allowed.
pub fn check_version_transition(
    current: &str,
    candidate: &str,
    minimum_required: Option<&str>,
    allow_downgrade: bool,
) -> Result<(), AgpError> {
    let cur = SemVer::parse(current)
        .ok_or_else(|| AgpError::new("AGP007", format!("invalid current version '{current}'"), false))?;
    let cand = SemVer::parse(candidate)
        .ok_or_else(|| AgpError::new("AGP007", format!("invalid candidate version '{candidate}'"), false))?;
    if let Some(min_s) = minimum_required {
        let min_v = SemVer::parse(min_s)
            .ok_or_else(|| AgpError::new("AGP007", format!("invalid minimum_version '{min_s}'"), false))?;
        if cur < min_v {
            return Err(AgpError::new(
                "AGP008",
                format!("installed version {cur} is below minimum required {min_v}"),
                false,
            ));
        }
    }
    if cand < cur && !allow_downgrade {
        return Err(AgpError::new(
            "AGP009",
            format!("downgrade from {cur} to {cand} blocked by policy"),
            false,
        ));
    }
    Ok(())
}

/// Privacy check: ensure public AGP update check payloads contain no sensitive host fields.
pub fn sanitize_update_check_payload(
    product: &str,
    current_version: &str,
    architecture: &str,
    channel: &str,
) -> Value {
    obj(vec![
        ("product", Value::String(product.into())),
        ("current_version", Value::String(current_version.into())),
        ("architecture", Value::String(architecture.into())),
        ("channel", Value::String(channel.into())),
        (
            "capabilities",
            Value::Array(
                DEFAULT_CAPABILITIES
                    .iter()
                    .map(|c| Value::String((*c).into()))
                    .collect(),
            ),
        ),
    ])
}

/// Bounded replay protector for authenticated AGP operations.
#[derive(Default)]
pub struct ReplayGuard {
    seen: BTreeSet<String>,
}

impl ReplayGuard {
    pub fn check_and_record(&mut self, request_id: &str) -> Result<(), AgpError> {
        if self.seen.contains(request_id) {
            return Err(AgpError::new(
                "AGP010",
                format!("replay detected for request_id '{request_id}'"),
                false,
            ));
        }
        if self.seen.len() >= 10_000 {
            self.seen.clear();
        }
        self.seen.insert(request_id.to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_negotiates_agp_envelope() {
        let env = AgpEnvelope::new(
            AgpMessageType::UpdateCheck,
            "req-001",
            sanitize_update_check_payload("aegis-firewall", "0.1.0", "amd64", "beta"),
        );
        let parsed = AgpEnvelope::parse_and_validate(&env.to_json().to_json_string()).unwrap();
        assert_eq!(parsed.message_type, AgpMessageType::UpdateCheck);
        assert_eq!(parsed.protocol_version, "1.2");
        // Verify AGP v1.0 & v1.1 backwards compatibility
        let v10 = r#"{"protocol":"AGP","protocol_version":"1.0","message_type":"AGP_UPDATE_CHECK","request_id":"req-v10","timestamp":"1","payload":{}}"#;
        let parsed_v10 = AgpEnvelope::parse_and_validate(v10).unwrap();
        assert_eq!(parsed_v10.protocol_version, "1.0");
        assert!(is_compatible_protocol_version("1.2"));
    }

    #[test]
    fn stable_channel_rejects_experimental_releases() {
        assert!(check_online_release_channel("stable", "rc", "1.0.0-rc.1").is_err());
        assert!(check_online_release_channel("stable", "stable", "1.0.0-rc.1").is_err());
        assert!(check_online_release_channel("stable", "stable", "1.0.0-").is_err());
        assert!(check_online_release_channel("stable", "beta", "1.0.0").is_err());
        assert!(check_online_release_channel("stable", "stable", "1.0.0").is_ok());
        assert!(check_online_release_channel("beta", "rc", "1.0.0-rc.1").is_ok());
        assert!(check_online_release_channel("rc", "rc", "1.0.0-rc.1").is_ok());
    }

    #[test]
    fn rejects_downgrade_and_forbidden_message_types() {
        assert!(check_version_transition("0.2.0", "0.1.0", None, false).is_err());
        assert!(check_version_transition("0.2.0", "0.1.0", None, true).is_ok());
        assert!(check_version_transition("0.0.9", "0.2.0", Some("0.1.0"), false).is_err());
        // SemVer 2.0.0 pre-release ordering fix (Phase 17.1)
        assert!(check_version_transition("0.4.0-beta.1", "0.4.0-beta.2", None, false).is_ok());
        assert!(check_version_transition("0.4.0-beta.2", "0.4.0-beta.1", None, false).is_err());
        assert!(check_version_transition("0.4.0-beta.2", "0.4.0", None, false).is_ok());
        let bad = r#"{"protocol":"AGP","protocol_version":"1.0","message_type":"AGP_EXEC_SHELL","request_id":"r1","timestamp":"1"}"#;
        assert!(AgpEnvelope::parse_and_validate(bad).is_err());
        // Cluster namespace requires AGP >= 1.1 and rejects unknown ops
        let c10 = r#"{"protocol":"AGP","protocol_version":"1.0","namespace":"cluster","message_type":"AGP_CLUSTER_HEARTBEAT","cluster_id":"c1","node_id":"n1","sequence":1,"term":1,"timestamp":"1","payload":{}}"#;
        assert_eq!(ClusterEnvelope::parse_and_validate(c10).unwrap_err().code, "AGP004");
        let cbad = r#"{"protocol":"AGP","protocol_version":"1.1","namespace":"cluster","message_type":"AGP_CLUSTER_EXEC","cluster_id":"c1","node_id":"n1","sequence":1,"term":1,"timestamp":"1","payload":{}}"#;
        assert_eq!(ClusterEnvelope::parse_and_validate(cbad).unwrap_err().code, "AGP005");
    }

    #[test]
    fn rejects_replay_and_invalid_protocol_version() {
        let mut rg = ReplayGuard::default();
        assert!(rg.check_and_record("req-abc").is_ok());
        assert_eq!(rg.check_and_record("req-abc").unwrap_err().code, "AGP010");
        assert!(!is_compatible_protocol_version("0.9"));
        assert!(!is_compatible_protocol_version("2.0"));
        assert!(is_compatible_protocol_version("1.0"));
        assert!(is_compatible_protocol_version("1.1"));
    }

    #[test]
    fn update_check_payload_omits_sensitive_fields() {
        let p = sanitize_update_check_payload("aegis-firewall", "0.1.0", "amd64", "beta")
            .to_json_string();
        assert!(!p.contains("mac"));
        assert!(!p.contains("secret"));
        assert!(!p.contains("serial"));
    }
}
