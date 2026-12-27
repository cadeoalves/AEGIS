//! Firewall policy model and strict offline validation.
//! Rejects untrusted characters, invalid CIDRs, out-of-range ports and shell meta-characters.

use crate::json::{obj, Value};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Drop,
    Reject,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Drop => "drop",
            Action::Reject => "reject",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "allow" | "accept" => Some(Action::Allow),
            "drop" => Some(Action::Drop),
            "reject" => Some(Action::Reject),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4Proto {
    Tcp,
    Udp,
    Icmp,
    IcmpV6,
    Any,
}

impl L4Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            L4Proto::Tcp => "tcp",
            L4Proto::Udp => "udp",
            L4Proto::Icmp => "icmp",
            L4Proto::IcmpV6 => "icmpv6",
            L4Proto::Any => "any",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tcp" => Some(L4Proto::Tcp),
            "udp" => Some(L4Proto::Udp),
            "icmp" => Some(L4Proto::Icmp),
            "icmpv6" => Some(L4Proto::IcmpV6),
            "any" => Some(L4Proto::Any),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainDirection {
    Input,
    Output,
    Forward,
}

impl ChainDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            ChainDirection::Input => "input",
            ChainDirection::Output => "output",
            ChainDirection::Forward => "forward",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "input" => Some(ChainDirection::Input),
            "output" => Some(ChainDirection::Output),
            "forward" => Some(ChainDirection::Forward),
            _ => None,
        }
    }
}

/// Legacy single-rule struct preserved for backwards compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub action: Action,
    pub protocol: Protocol,
    pub destination_port: u16,
    pub interface: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ValidationError {
    EmptyInterface,
    InvalidInterface,
    InvalidPort,
    InvalidCidr,
    InvalidZone,
    InvalidComment,
    InvalidRateLimit,
    DuplicateRuleId,
}

pub fn validate_interface_name(name: &str) -> Result<(), ValidationError> {
    if name.is_empty() {
        return Err(ValidationError::EmptyInterface);
    }
    if name.len() > 15
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
    {
        return Err(ValidationError::InvalidInterface);
    }
    Ok(())
}

pub fn parse_cidr_or_ip(input: &str) -> Result<(IpAddr, u8), ValidationError> {
    if input.is_empty() || input.len() > 64 {
        return Err(ValidationError::InvalidCidr);
    }
    if let Some((ip_part, prefix_part)) = input.split_once('/') {
        let ip: IpAddr = ip_part.parse().map_err(|_| ValidationError::InvalidCidr)?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| ValidationError::InvalidCidr)?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(ValidationError::InvalidCidr);
        }
        Ok((ip, prefix))
    } else {
        let ip: IpAddr = input.parse().map_err(|_| ValidationError::InvalidCidr)?;
        let prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Ok((ip, prefix))
    }
}

pub fn validate_zone_name(zone: &str) -> Result<(), ValidationError> {
    if zone.is_empty()
        || zone.len() > 32
        || !zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ValidationError::InvalidZone);
    }
    Ok(())
}

pub fn validate_comment(comment: &str) -> Result<(), ValidationError> {
    if comment.len() > 120
        || !comment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-' | b'.' | b':'))
    {
        return Err(ValidationError::InvalidComment);
    }
    Ok(())
}

impl Rule {
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_interface_name(&self.interface)?;
        if self.destination_port == 0 {
            return Err(ValidationError::InvalidPort);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimit {
    pub packets: u32,
    pub per: String, // "second" | "minute" | "hour"
    pub burst: u32,
}

impl RateLimit {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.packets == 0
            || self.burst == 0
            || !matches!(self.per.as_str(), "second" | "minute" | "hour")
        {
            return Err(ValidationError::InvalidRateLimit);
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("packets", Value::Number(self.packets as f64)),
            ("per", Value::String(self.per.clone())),
            ("burst", Value::Number(self.burst as f64)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub id: String,
    pub enabled: bool,
    pub direction: ChainDirection,
    pub action: Action,
    pub protocol: L4Proto,
    pub in_interface: Option<String>,
    pub out_interface: Option<String>,
    pub zone: Option<String>,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub dport_start: Option<u16>,
    pub dport_end: Option<u16>,
    pub rate_limit: Option<RateLimit>,
    pub log: bool,
    pub comment: Option<String>,
}

impl PolicyRule {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.id.is_empty()
            || self.id.len() > 48
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(ValidationError::InvalidComment);
        }
        if let Some(ref i) = self.in_interface {
            validate_interface_name(i)?;
        }
        if let Some(ref o) = self.out_interface {
            validate_interface_name(o)?;
        }
        if let Some(ref z) = self.zone {
            validate_zone_name(z)?;
        }
        if let Some(ref s) = self.src {
            parse_cidr_or_ip(s)?;
        }
        if let Some(ref d) = self.dst {
            parse_cidr_or_ip(d)?;
        }
        match (self.dport_start, self.dport_end) {
            (Some(0), _) | (_, Some(0)) => return Err(ValidationError::InvalidPort),
            (Some(s), Some(e)) if s > e => return Err(ValidationError::InvalidPort),
            (None, Some(_)) => return Err(ValidationError::InvalidPort),
            _ => {}
        }
        if let Some(ref rl) = self.rate_limit {
            rl.validate()?;
        }
        if let Some(ref c) = self.comment {
            validate_comment(c)?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("enabled", Value::Bool(self.enabled)),
            ("direction", Value::String(self.direction.as_str().into())),
            ("action", Value::String(self.action.as_str().into())),
            ("protocol", Value::String(self.protocol.as_str().into())),
            (
                "in_interface",
                self.in_interface
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
            (
                "out_interface",
                self.out_interface
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
            (
                "zone",
                self.zone
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
            (
                "src",
                self.src
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
            (
                "dst",
                self.dst
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
            (
                "dport_start",
                self.dport_start
                    .map(|v| Value::Number(v as f64))
                    .unwrap_or(Value::Null),
            ),
            (
                "dport_end",
                self.dport_end
                    .map(|v| Value::Number(v as f64))
                    .unwrap_or(Value::Null),
            ),
            (
                "rate_limit",
                self.rate_limit
                    .as_ref()
                    .map(|r| r.to_json())
                    .unwrap_or(Value::Null),
            ),
            ("log", Value::Bool(self.log)),
            (
                "comment",
                self.comment
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
        ])
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let id = v.get_str("id").ok_or("missing rule id")?.to_string();
        let enabled = v.get_bool("enabled").unwrap_or(true);
        let direction = ChainDirection::parse(v.get_str("direction").unwrap_or("input"))
            .ok_or("invalid direction")?;
        let action =
            Action::parse(v.get_str("action").ok_or("missing action")?).ok_or("invalid action")?;
        let protocol = L4Proto::parse(v.get_str("protocol").unwrap_or("tcp"))
            .ok_or("invalid protocol")?;
        let opt_str = |k: &str| v.get_str(k).filter(|s| !s.is_empty()).map(str::to_string);
        let dport_start = v.get_u64("dport_start").map(|n| n as u16);
        let dport_end = v.get_u64("dport_end").map(|n| n as u16);
        let rate_limit = if let Some(rl) = v.get("rate_limit").and_then(|x| x.as_object()) {
            let packets = rl.get("packets").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let per = rl
                .get("per")
                .and_then(|x| x.as_str())
                .unwrap_or("second")
                .to_string();
            let burst = rl.get("burst").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            Some(RateLimit {
                packets,
                per,
                burst,
            })
        } else {
            None
        };
        let rule = PolicyRule {
            id,
            enabled,
            direction,
            action,
            protocol,
            in_interface: opt_str("in_interface"),
            out_interface: opt_str("out_interface"),
            zone: opt_str("zone"),
            src: opt_str("src"),
            dst: opt_str("dst"),
            dport_start,
            dport_end,
            rate_limit,
            log: v.get_bool("log").unwrap_or(false),
            comment: opt_str("comment"),
        };
        rule.validate().map_err(|e| format!("{e:?}"))?;
        Ok(rule)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NatKind {
    Masquerade,
    Snat,
    Dnat,
}

impl NatKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NatKind::Masquerade => "masquerade",
            NatKind::Snat => "snat",
            NatKind::Dnat => "dnat",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "masquerade" => Some(NatKind::Masquerade),
            "snat" => Some(NatKind::Snat),
            "dnat" => Some(NatKind::Dnat),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatRule {
    pub id: String,
    pub enabled: bool,
    pub kind: NatKind,
    pub in_interface: Option<String>,
    pub out_interface: Option<String>,
    pub protocol: Option<L4Proto>,
    pub src: Option<String>,
    pub dst_port: Option<u16>,
    pub to_addr: Option<String>,
    pub to_port: Option<u16>,
    pub comment: Option<String>,
}

impl NatRule {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.id.is_empty()
            || self.id.len() > 48
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(ValidationError::InvalidComment);
        }
        if let Some(ref i) = self.in_interface {
            validate_interface_name(i)?;
        }
        if let Some(ref o) = self.out_interface {
            validate_interface_name(o)?;
        }
        if let Some(ref s) = self.src {
            parse_cidr_or_ip(s)?;
        }
        if matches!(self.dst_port, Some(0)) || matches!(self.to_port, Some(0)) {
            return Err(ValidationError::InvalidPort);
        }
        if matches!(self.kind, NatKind::Snat | NatKind::Dnat) {
            let addr = self
                .to_addr
                .as_deref()
                .ok_or(ValidationError::InvalidCidr)?;
            let _: IpAddr = addr.parse().map_err(|_| ValidationError::InvalidCidr)?;
        }
        if let Some(ref c) = self.comment {
            validate_comment(c)?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::String(self.id.clone())),
            ("enabled", Value::Bool(self.enabled)),
            ("kind", Value::String(self.kind.as_str().into())),
            (
                "in_interface",
                self.in_interface
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
            (
                "out_interface",
                self.out_interface
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
            (
                "protocol",
                self.protocol
                    .map(|p| Value::String(p.as_str().into()))
                    .unwrap_or(Value::Null),
            ),
            (
                "src",
                self.src
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
            (
                "dst_port",
                self.dst_port
                    .map(|v| Value::Number(v as f64))
                    .unwrap_or(Value::Null),
            ),
            (
                "to_addr",
                self.to_addr
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
            (
                "to_port",
                self.to_port
                    .map(|v| Value::Number(v as f64))
                    .unwrap_or(Value::Null),
            ),
            (
                "comment",
                self.comment
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
        ])
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let opt_str = |k: &str| v.get_str(k).filter(|s| !s.is_empty()).map(str::to_string);
        let rule = NatRule {
            id: v.get_str("id").ok_or("missing nat id")?.to_string(),
            enabled: v.get_bool("enabled").unwrap_or(true),
            kind: NatKind::parse(v.get_str("kind").ok_or("missing nat kind")?)
                .ok_or("invalid nat kind")?,
            in_interface: opt_str("in_interface"),
            out_interface: opt_str("out_interface"),
            protocol: v.get_str("protocol").and_then(L4Proto::parse),
            src: opt_str("src"),
            dst_port: v.get_u64("dst_port").map(|n| n as u16),
            to_addr: opt_str("to_addr"),
            to_port: v.get_u64("to_port").map(|n| n as u16),
            comment: opt_str("comment"),
        };
        rule.validate().map_err(|e| format!("{e:?}"))?;
        Ok(rule)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallPolicy {
    pub version: u64,
    pub anti_spoofing: bool,
    pub default_input: Action,
    pub default_output: Action,
    pub default_forward: Action,
    pub wan_interface: Option<String>,
    pub rules: Vec<PolicyRule>,
    pub nat_rules: Vec<NatRule>,
}

impl Default for FirewallPolicy {
    fn default() -> Self {
        Self {
            version: 1,
            anti_spoofing: true,
            default_input: Action::Drop,
            default_output: Action::Allow,
            default_forward: Action::Drop,
            wan_interface: None,
            rules: Vec::new(),
            nat_rules: Vec::new(),
        }
    }
}

impl FirewallPolicy {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if let Some(ref w) = self.wan_interface {
            validate_interface_name(w)?;
        }
        let mut seen = std::collections::BTreeSet::new();
        for r in &self.rules {
            r.validate()?;
            if !seen.insert(&r.id) {
                return Err(ValidationError::DuplicateRuleId);
            }
        }
        let mut nat_seen = std::collections::BTreeSet::new();
        for n in &self.nat_rules {
            n.validate()?;
            if !nat_seen.insert(&n.id) {
                return Err(ValidationError::DuplicateRuleId);
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        obj(vec![
            ("version", Value::Number(self.version as f64)),
            ("anti_spoofing", Value::Bool(self.anti_spoofing)),
            (
                "default_input",
                Value::String(self.default_input.as_str().into()),
            ),
            (
                "default_output",
                Value::String(self.default_output.as_str().into()),
            ),
            (
                "default_forward",
                Value::String(self.default_forward.as_str().into()),
            ),
            (
                "wan_interface",
                self.wan_interface
                    .as_ref()
                    .map(|v| Value::String(v.clone()))
                    .unwrap_or(Value::Null),
            ),
            (
                "rules",
                Value::Array(self.rules.iter().map(|r| r.to_json()).collect()),
            ),
            (
                "nat_rules",
                Value::Array(self.nat_rules.iter().map(|n| n.to_json()).collect()),
            ),
        ])
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let mut rules = Vec::new();
        if let Some(arr) = v.get("rules").and_then(|x| x.as_array()) {
            for item in arr {
                rules.push(PolicyRule::from_json(item)?);
            }
        }
        let mut nat_rules = Vec::new();
        if let Some(arr) = v.get("nat_rules").and_then(|x| x.as_array()) {
            for item in arr {
                nat_rules.push(NatRule::from_json(item)?);
            }
        }
        let p = FirewallPolicy {
            version: v.get_u64("version").unwrap_or(1),
            anti_spoofing: v.get_bool("anti_spoofing").unwrap_or(true),
            default_input: v
                .get_str("default_input")
                .and_then(Action::parse)
                .unwrap_or(Action::Drop),
            default_output: v
                .get_str("default_output")
                .and_then(Action::parse)
                .unwrap_or(Action::Allow),
            default_forward: v
                .get_str("default_forward")
                .and_then(Action::parse)
                .unwrap_or(Action::Drop),
            wan_interface: v
                .get_str("wan_interface")
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            rules,
            nat_rules,
        };
        p.validate().map_err(|e| format!("{e:?}"))?;
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> Rule {
        Rule {
            action: Action::Allow,
            protocol: Protocol::Tcp,
            destination_port: 443,
            interface: "eth0".into(),
        }
    }

    #[test]
    fn valid_rule() {
        assert_eq!(rule().validate(), Ok(()));
    }

    #[test]
    fn rejects_missing_or_invalid_interface() {
        for name in ["", ".", "..", "eth0;drop", "eth 0", "0123456789abcdef"] {
            let mut r = rule();
            r.interface = name.into();
            assert!(r.validate().is_err(), "accepted {name:?}");
        }
    }

    #[test]
    fn accepts_common_interface_names() {
        for name in ["eth0", "enp1s0.20", "br-lan", "wg_0"] {
            let mut r = rule();
            r.interface = name.into();
            assert_eq!(r.validate(), Ok(()), "rejected {name:?}");
        }
    }

    #[test]
    fn rejects_port_zero() {
        let mut r = rule();
        r.destination_port = 0;
        assert_eq!(r.validate(), Err(ValidationError::InvalidPort));
    }

    #[test]
    fn validates_ipv4_and_ipv6_cidrs() {
        assert!(parse_cidr_or_ip("10.0.0.0/24").is_ok());
        assert!(parse_cidr_or_ip("fd42:1::/64").is_ok());
        assert!(parse_cidr_or_ip("192.0.2.1").is_ok());
        assert!(parse_cidr_or_ip("10.0.0.0/33").is_err());
        assert!(parse_cidr_or_ip("fd42::/129").is_err());
        assert!(parse_cidr_or_ip("10.0.0.1; drop").is_err());
    }
}
