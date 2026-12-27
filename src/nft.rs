//! Safe offline rendering of validated rules and complete dedicated nftables tables.
//! Never emits global `flush ruleset` and never interpolates untrusted strings into a shell.

use crate::policy::{
    parse_cidr_or_ip, Action, ChainDirection, FirewallPolicy, L4Proto, NatKind, NatRule,
    PolicyRule, Protocol, Rule, ValidationError,
};
use std::net::IpAddr;

/// Render one validated input rule as an nftables fragment.
pub fn render_input_rule(rule: &Rule) -> Result<String, ValidationError> {
    rule.validate()?;
    let protocol = match rule.protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    };
    let action = action_verb(rule.action);
    Ok(format!(
        "iifname \"{}\" {} dport {} counter {}",
        rule.interface, protocol, rule.destination_port, action
    ))
}

fn action_verb(a: Action) -> &'static str {
    match a {
        Action::Allow => "accept",
        Action::Drop => "drop",
        Action::Reject => "reject",
    }
}

pub fn validate_table_name(name: &str) -> Result<(), ValidationError> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(ValidationError::InvalidInterface);
    }
    Ok(())
}

fn render_policy_rule(rule: &PolicyRule) -> Result<String, ValidationError> {
    rule.validate()?;
    let mut parts: Vec<String> = Vec::new();
    if let Some(ref i) = rule.in_interface {
        parts.push(format!("iifname \"{i}\""));
    }
    if let Some(ref o) = rule.out_interface {
        parts.push(format!("oifname \"{o}\""));
    }
    if let Some(ref s) = rule.src {
        let (ip, _) = parse_cidr_or_ip(s)?;
        match ip {
            IpAddr::V4(_) => parts.push(format!("ip saddr {s}")),
            IpAddr::V6(_) => parts.push(format!("ip6 saddr {s}")),
        }
    }
    if let Some(ref d) = rule.dst {
        let (ip, _) = parse_cidr_or_ip(d)?;
        match ip {
            IpAddr::V4(_) => parts.push(format!("ip daddr {d}")),
            IpAddr::V6(_) => parts.push(format!("ip6 daddr {d}")),
        }
    }
    match rule.protocol {
        L4Proto::Tcp => parts.push("meta l4proto tcp".into()),
        L4Proto::Udp => parts.push("meta l4proto udp".into()),
        L4Proto::Icmp => parts.push("ip protocol icmp".into()),
        L4Proto::IcmpV6 => parts.push("ip6 nexthdr icmpv6".into()),
        L4Proto::Any => {}
    }
    if matches!(rule.protocol, L4Proto::Tcp | L4Proto::Udp) {
        let p = rule.protocol.as_str();
        match (rule.dport_start, rule.dport_end) {
            (Some(s), Some(e)) if s != e => parts.push(format!("{p} dport {s}-{e}")),
            (Some(s), _) => parts.push(format!("{p} dport {s}")),
            _ => {}
        }
    }
    if let Some(ref rl) = rule.rate_limit {
        parts.push(format!(
            "limit rate {}/{} burst {} packets",
            rl.packets, rl.per, rl.burst
        ));
    }
    if rule.log {
        parts.push(format!("log prefix \"aegis-{} \"", rule.id));
    }
    parts.push("counter".into());
    parts.push(action_verb(rule.action).into());
    if let Some(ref c) = rule.comment {
        parts.push(format!("comment \"{c}\""));
    }
    Ok(parts.join(" "))
}

fn render_nat_rule(rule: &NatRule) -> Result<(bool, String), ValidationError> {
    rule.validate()?;
    let mut parts: Vec<String> = Vec::new();
    let is_prerouting = matches!(rule.kind, NatKind::Dnat);
    if let Some(ref i) = rule.in_interface {
        parts.push(format!("iifname \"{i}\""));
    }
    if let Some(ref o) = rule.out_interface {
        parts.push(format!("oifname \"{o}\""));
    }
    if let Some(ref s) = rule.src {
        let (ip, _) = parse_cidr_or_ip(s)?;
        match ip {
            IpAddr::V4(_) => parts.push(format!("ip saddr {s}")),
            IpAddr::V6(_) => parts.push(format!("ip6 saddr {s}")),
        }
    }
    if let Some(p) = rule.protocol {
        match (p, rule.dst_port) {
            (L4Proto::Tcp, Some(dp)) => parts.push(format!("tcp dport {dp}")),
            (L4Proto::Udp, Some(dp)) => parts.push(format!("udp dport {dp}")),
            (L4Proto::Tcp, None) => parts.push("meta l4proto tcp".into()),
            (L4Proto::Udp, None) => parts.push("meta l4proto udp".into()),
            _ => {}
        }
    }
    parts.push("counter".into());
    match rule.kind {
        NatKind::Masquerade => parts.push("masquerade".into()),
        NatKind::Snat => {
            let addr = rule.to_addr.as_deref().unwrap_or_default();
            if let Some(tp) = rule.to_port {
                parts.push(format!("snat to {addr}:{tp}"));
            } else {
                parts.push(format!("snat to {addr}"));
            }
        }
        NatKind::Dnat => {
            let addr = rule.to_addr.as_deref().unwrap_or_default();
            if let Some(tp) = rule.to_port {
                parts.push(format!("dnat to {addr}:{tp}"));
            } else {
                parts.push(format!("dnat to {addr}"));
            }
        }
    }
    if let Some(ref c) = rule.comment {
        parts.push(format!("comment \"{c}\""));
    }
    Ok((is_prerouting, parts.join(" ")))
}

/// Render an atomic nftables batch scoped strictly to `inet <table>` (and optional NAT).
/// Never executes `flush ruleset` so unrelated host/container tables remain untouched.
pub fn render_policy(policy: &FirewallPolicy, table_name: &str) -> Result<String, ValidationError> {
    validate_table_name(table_name)?;
    policy.validate()?;

    let mut out = String::new();
    out.push_str(&format!("# AEGIS managed ruleset (version {})\n", policy.version));
    out.push_str(&format!("add table inet {table_name}\n"));
    out.push_str(&format!("delete table inet {table_name}\n"));
    out.push_str(&format!("table inet {table_name} {{\n"));

    let mut input_lines = vec![
        "iif \"lo\" accept".to_string(),
        "ct state established,related accept".to_string(),
        "ct state invalid counter drop".to_string(),
    ];
    let mut output_lines = vec![
        "oif \"lo\" accept".to_string(),
        "ct state established,related accept".to_string(),
    ];
    let mut forward_lines = vec![
        "ct state established,related accept".to_string(),
        "ct state invalid counter drop".to_string(),
    ];

    if policy.anti_spoofing {
        if let Some(ref wan) = policy.wan_interface {
            for bogon in ["127.0.0.0/8", "0.0.0.0/8"] {
                input_lines.push(format!("iifname \"{wan}\" ip saddr {bogon} counter drop"));
                forward_lines.push(format!("iifname \"{wan}\" ip saddr {bogon} counter drop"));
            }
        }
    }

    for r in &policy.rules {
        if !r.enabled {
            continue;
        }
        let line = render_policy_rule(r)?;
        match r.direction {
            ChainDirection::Input => input_lines.push(line),
            ChainDirection::Output => output_lines.push(line),
            ChainDirection::Forward => forward_lines.push(line),
        }
    }

    out.push_str(&format!(
        "    chain input {{\n        type filter hook input priority 0; policy {};\n",
        action_verb(policy.default_input)
    ));
    for l in input_lines {
        out.push_str(&format!("        {l}\n"));
    }
    out.push_str("    }\n");

    out.push_str(&format!(
        "    chain output {{\n        type filter hook output priority 0; policy {};\n",
        action_verb(policy.default_output)
    ));
    for l in output_lines {
        out.push_str(&format!("        {l}\n"));
    }
    out.push_str("    }\n");

    out.push_str(&format!(
        "    chain forward {{\n        type filter hook forward priority 0; policy {};\n",
        action_verb(policy.default_forward)
    ));
    for l in forward_lines {
        out.push_str(&format!("        {l}\n"));
    }
    out.push_str("    }\n");

    // Optional NAT chains inside the same dedicated inet table.
    let mut pre = Vec::new();
    let mut post = Vec::new();
    for nr in &policy.nat_rules {
        if !nr.enabled {
            continue;
        }
        let (is_pre, line) = render_nat_rule(nr)?;
        if is_pre {
            pre.push(line);
        } else {
            post.push(line);
        }
    }
    if !pre.is_empty() {
        out.push_str("    chain prerouting {\n        type nat hook prerouting priority dstnat; policy accept;\n");
        for l in pre {
            out.push_str(&format!("        {l}\n"));
        }
        out.push_str("    }\n");
    }
    if !post.is_empty() {
        out.push_str("    chain postrouting {\n        type nat hook postrouting priority srcnat; policy accept;\n");
        for l in post {
            out.push_str(&format!("        {l}\n"));
        }
        out.push_str("    }\n");
    }

    out.push_str("}\n");
    Ok(out)
}

/// Produce a simple line-by-line unified diff between old and candidate rulesets.
pub fn diff_rulesets(old: &str, new: &str) -> String {
    if old == new {
        return String::from("(no changes)\n");
    }
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let mut out = String::from("--- active\n+++ candidate\n");
    let max = old_lines.len().max(new_lines.len());
    for i in 0..max {
        match (old_lines.get(i), new_lines.get(i)) {
            (Some(a), Some(b)) if a == b => out.push_str(&format!(" {a}\n")),
            (Some(a), Some(b)) => {
                out.push_str(&format!("-{a}\n"));
                out.push_str(&format!("+{b}\n"));
            }
            (Some(a), None) => out.push_str(&format!("-{a}\n")),
            (None, Some(b)) => out.push_str(&format!("+{b}\n")),
            (None, None) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::RateLimit;

    #[test]
    fn renders_validated_rule() {
        let rule = Rule {
            action: Action::Allow,
            protocol: Protocol::Tcp,
            destination_port: 443,
            interface: "eth0".into(),
        };
        assert_eq!(
            render_input_rule(&rule).unwrap(),
            "iifname \"eth0\" tcp dport 443 counter accept"
        );
    }

    #[test]
    fn rejects_injection_before_rendering() {
        let rule = Rule {
            action: Action::Drop,
            protocol: Protocol::Udp,
            destination_port: 53,
            interface: "eth0\"; flush ruleset".into(),
        };
        assert!(render_input_rule(&rule).is_err());
    }

    #[test]
    fn rejects_zero_port() {
        let rule = Rule {
            action: Action::Reject,
            protocol: Protocol::Tcp,
            destination_port: 0,
            interface: "wan".into(),
        };
        assert_eq!(render_input_rule(&rule), Err(ValidationError::InvalidPort));
    }

    #[test]
    fn renders_full_policy_without_global_flush() {
        let policy = FirewallPolicy {
            version: 2,
            anti_spoofing: true,
            wan_interface: Some("wan0".into()),
            rules: vec![PolicyRule {
                id: "allow-ssh-mgmt".into(),
                enabled: true,
                direction: ChainDirection::Input,
                action: Action::Allow,
                protocol: L4Proto::Tcp,
                in_interface: Some("lan0".into()),
                out_interface: None,
                zone: Some("mgmt".into()),
                src: Some("10.0.0.0/24".into()),
                dst: None,
                dport_start: Some(22),
                dport_end: Some(22),
                rate_limit: Some(RateLimit {
                    packets: 10,
                    per: "minute".into(),
                    burst: 5,
                }),
                log: true,
                comment: Some("Admin SSH".into()),
            }],
            nat_rules: vec![NatRule {
                id: "wan-masq".into(),
                enabled: true,
                kind: NatKind::Masquerade,
                in_interface: None,
                out_interface: Some("wan0".into()),
                protocol: None,
                src: Some("10.0.0.0/24".into()),
                dst_port: None,
                to_addr: None,
                to_port: None,
                comment: None,
            }],
            ..FirewallPolicy::default()
        };
        let rendered = render_policy(&policy, "aegis_lab").unwrap();
        assert!(!rendered.contains("flush ruleset"));
        assert!(rendered.contains("table inet aegis_lab"));
        assert!(rendered.contains("limit rate 10/minute burst 5 packets"));
        assert!(rendered.contains("masquerade"));
    }
}
