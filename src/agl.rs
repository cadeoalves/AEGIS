//! AGL (AEGIS Guard Language) — internal security policy DSL.
//!
//! AGL is intentionally NOT a general-purpose language. It enforces static
//! confidentiality tracking (`Public` vs `Secret`), bounded parsing, strict
//! input validation, and produces a verified IR for firewall and DNS policies.

use crate::json::{obj, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_SOURCE_BYTES: usize = 64 * 1024;
pub const MAX_STATEMENTS: usize = 512;
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    Public,
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Text,
    Int,
    Bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub span: Span,
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {}:{}: {}",
            self.code, self.span.line, self.span.col, self.message
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrFirewallRule {
    pub name: String,
    pub action: String,
    pub direction: String,
    pub proto: String,
    pub iface: Option<String>,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub dport: Option<u16>,
    pub zone: Option<String>,
    pub log: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrDnsRule {
    pub name: String,
    pub action: String,
    pub domain: String,
    pub zone: Option<String>,
    pub ttl: Option<u32>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrBinding {
    pub name: String,
    pub label: Label,
    pub kind: ValueKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrProgram {
    pub version: u32,
    pub bindings: Vec<IrBinding>,
    pub firewall_rules: Vec<IrFirewallRule>,
    pub dns_rules: Vec<IrDnsRule>,
}

impl IrProgram {
    pub fn to_json(&self) -> Value {
        let bindings = self
            .bindings
            .iter()
            .map(|b| {
                obj(vec![
                    ("name", Value::String(b.name.clone())),
                    (
                        "label",
                        Value::String(
                            match b.label {
                                Label::Public => "public",
                                Label::Secret => "secret",
                            }
                            .into(),
                        ),
                    ),
                    (
                        "kind",
                        Value::String(
                            match b.kind {
                                ValueKind::Text => "text",
                                ValueKind::Int => "int",
                                ValueKind::Bool => "bool",
                            }
                            .into(),
                        ),
                    ),
                    ("line", Value::Number(b.span.line as f64)),
                ])
            })
            .collect();

        let fw = self
            .firewall_rules
            .iter()
            .map(|r| {
                obj(vec![
                    ("name", Value::String(r.name.clone())),
                    ("action", Value::String(r.action.clone())),
                    ("direction", Value::String(r.direction.clone())),
                    ("proto", Value::String(r.proto.clone())),
                    (
                        "iface",
                        r.iface
                            .as_ref()
                            .map(|v| Value::String(v.clone()))
                            .unwrap_or(Value::Null),
                    ),
                    (
                        "src",
                        r.src
                            .as_ref()
                            .map(|v| Value::String(v.clone()))
                            .unwrap_or(Value::Null),
                    ),
                    (
                        "dst",
                        r.dst
                            .as_ref()
                            .map(|v| Value::String(v.clone()))
                            .unwrap_or(Value::Null),
                    ),
                    (
                        "dport",
                        r.dport
                            .map(|v| Value::Number(v as f64))
                            .unwrap_or(Value::Null),
                    ),
                    (
                        "zone",
                        r.zone
                            .as_ref()
                            .map(|v| Value::String(v.clone()))
                            .unwrap_or(Value::Null),
                    ),
                    ("log", Value::Bool(r.log)),
                    ("line", Value::Number(r.span.line as f64)),
                ])
            })
            .collect();

        let dns = self
            .dns_rules
            .iter()
            .map(|r| {
                obj(vec![
                    ("name", Value::String(r.name.clone())),
                    ("action", Value::String(r.action.clone())),
                    ("domain", Value::String(r.domain.clone())),
                    (
                        "zone",
                        r.zone
                            .as_ref()
                            .map(|v| Value::String(v.clone()))
                            .unwrap_or(Value::Null),
                    ),
                    (
                        "ttl",
                        r.ttl
                            .map(|v| Value::Number(v as f64))
                            .unwrap_or(Value::Null),
                    ),
                    ("line", Value::Number(r.span.line as f64)),
                ])
            })
            .collect();

        obj(vec![
            ("version", Value::Number(self.version as f64)),
            ("bindings", Value::Array(bindings)),
            ("firewall_rules", Value::Array(fw)),
            ("dns_rules", Value::Array(dns)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Str(String, Span),
    Int(i64, Span),
    Bool(bool, Span),
    Ident(String, Span),
    Concat(Box<Expr>, Box<Expr>, Span),
}

impl Expr {
    fn span(&self) -> Span {
        match self {
            Expr::Str(_, s)
            | Expr::Int(_, s)
            | Expr::Bool(_, s)
            | Expr::Ident(_, s)
            | Expr::Concat(_, _, s) => *s,
        }
    }
}

#[derive(Debug, Clone)]
enum TypedValue {
    Text(String),
    Int(i64),
    Bool(bool),
}

impl TypedValue {
    fn kind(&self) -> ValueKind {
        match self {
            TypedValue::Text(_) => ValueKind::Text,
            TypedValue::Int(_) => ValueKind::Int,
            TypedValue::Bool(_) => ValueKind::Bool,
        }
    }
}

#[derive(Debug, Clone)]
struct BindingEntry {
    label: Label,
    val: TypedValue,
    span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident(String),
    Str(String),
    Int(i64),
    Eq,
    Plus,
    Colon,
    Semicolon,
    LBrace,
    RBrace,
    LParen,
    RParen,
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    span: Span,
}

fn lex(src: &str) -> Result<Vec<Token>, Vec<Diagnostic>> {
    if src.len() > MAX_SOURCE_BYTES {
        return Err(vec![Diagnostic {
            code: "AGL001",
            span: Span { line: 1, col: 1 },
            message: format!("source exceeds maximum limit of {MAX_SOURCE_BYTES} bytes"),
        }]);
    }
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut line = 1;
    let mut col = 1;
    let mut tokens = Vec::new();
    let mut diags = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' => {
                i += 1;
                col += 1;
            }
            b'\n' => {
                i += 1;
                line += 1;
                col = 1;
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                    col += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                    col += 1;
                }
            }
            b'=' => {
                tokens.push(Token {
                    kind: TokenKind::Eq,
                    span: Span { line, col },
                });
                i += 1;
                col += 1;
            }
            b'+' => {
                tokens.push(Token {
                    kind: TokenKind::Plus,
                    span: Span { line, col },
                });
                i += 1;
                col += 1;
            }
            b':' => {
                tokens.push(Token {
                    kind: TokenKind::Colon,
                    span: Span { line, col },
                });
                i += 1;
                col += 1;
            }
            b';' => {
                tokens.push(Token {
                    kind: TokenKind::Semicolon,
                    span: Span { line, col },
                });
                i += 1;
                col += 1;
            }
            b'{' => {
                tokens.push(Token {
                    kind: TokenKind::LBrace,
                    span: Span { line, col },
                });
                i += 1;
                col += 1;
            }
            b'}' => {
                tokens.push(Token {
                    kind: TokenKind::RBrace,
                    span: Span { line, col },
                });
                i += 1;
                col += 1;
            }
            b'(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    span: Span { line, col },
                });
                i += 1;
                col += 1;
            }
            b')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    span: Span { line, col },
                });
                i += 1;
                col += 1;
            }
            b'"' => {
                let start_span = Span { line, col };
                i += 1;
                col += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == b'"' {
                        i += 1;
                        col += 1;
                        closed = true;
                        break;
                    }
                    if c == b'\n' || c == b'\r' {
                        break;
                    }
                    if c == b'\\' {
                        i += 1;
                        col += 1;
                        if i >= bytes.len() {
                            break;
                        }
                        match bytes[i] {
                            b'"' => s.push('"'),
                            b'\\' => s.push('\\'),
                            other => {
                                diags.push(Diagnostic {
                                    code: "AGL002",
                                    span: Span { line, col },
                                    message: format!("unsupported escape '\\{}'", other as char),
                                });
                            }
                        }
                        i += 1;
                        col += 1;
                        continue;
                    }
                    if c < 0x20 || c >= 0x7f {
                        diags.push(Diagnostic {
                            code: "AGL002",
                            span: Span { line, col },
                            message: "non-printable or non-ASCII character inside string literal"
                                .into(),
                        });
                    } else {
                        s.push(c as char);
                    }
                    i += 1;
                    col += 1;
                }
                if !closed {
                    diags.push(Diagnostic {
                        code: "AGL002",
                        span: start_span,
                        message: "unterminated string literal".into(),
                    });
                }
                tokens.push(Token {
                    kind: TokenKind::Str(s),
                    span: start_span,
                });
            }
            b'0'..=b'9' => {
                let start_span = Span { line, col };
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                    col += 1;
                }
                let raw = std::str::from_utf8(&bytes[start..i]).unwrap_or("");
                match raw.parse::<i64>() {
                    Ok(v) => tokens.push(Token {
                        kind: TokenKind::Int(v),
                        span: start_span,
                    }),
                    Err(_) => diags.push(Diagnostic {
                        code: "AGL002",
                        span: start_span,
                        message: format!("integer literal out of range: {raw}"),
                    }),
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start_span = Span { line, col };
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
                {
                    i += 1;
                    col += 1;
                }
                let ident = std::str::from_utf8(&bytes[start..i])
                    .unwrap_or("")
                    .to_string();
                tokens.push(Token {
                    kind: TokenKind::Ident(ident),
                    span: start_span,
                });
            }
            other => {
                diags.push(Diagnostic {
                    code: "AGL002",
                    span: Span { line, col },
                    message: format!("unexpected character '{}'", other as char),
                });
                i += 1;
                col += 1;
            }
        }
    }

    if !diags.is_empty() {
        return Err(diags);
    }
    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span { line, col },
    });
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    diags: Vec<Diagnostic>,
}

impl Parser {
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn err(&mut self, code: &'static str, span: Span, msg: impl Into<String>) {
        self.diags.push(Diagnostic {
            code,
            span,
            message: msg.into(),
        });
    }

    fn expect_ident(&mut self, ctx: &str) -> Option<(String, Span)> {
        let t = self.bump();
        match t.kind {
            TokenKind::Ident(s) => Some((s, t.span)),
            _ => {
                self.err("AGL003", t.span, format!("expected identifier for {ctx}"));
                None
            }
        }
    }

    fn expect_kind(&mut self, expected: TokenKind, label: &str) -> Option<Span> {
        let t = self.bump();
        if t.kind == expected {
            Some(t.span)
        } else {
            self.err("AGL003", t.span, format!("expected {label}"));
            None
        }
    }

    fn parse_expr(&mut self, depth: usize) -> Option<Expr> {
        if depth > MAX_DEPTH {
            let sp = self.peek().span;
            self.err(
                "AGL004",
                sp,
                format!("expression nesting exceeds max depth {MAX_DEPTH}"),
            );
            return None;
        }
        let mut lhs = self.parse_primary(depth)?;
        while self.peek().kind == TokenKind::Plus {
            let plus_span = self.bump().span;
            let rhs = self.parse_primary(depth + 1)?;
            lhs = Expr::Concat(Box::new(lhs), Box::new(rhs), plus_span);
        }
        Some(lhs)
    }

    fn parse_primary(&mut self, depth: usize) -> Option<Expr> {
        if depth > MAX_DEPTH {
            let sp = self.peek().span;
            self.err(
                "AGL004",
                sp,
                format!("expression nesting exceeds max depth {MAX_DEPTH}"),
            );
            return None;
        }
        let tok = self.bump();
        match tok.kind {
            TokenKind::Str(s) => Some(Expr::Str(s, tok.span)),
            TokenKind::Int(v) => Some(Expr::Int(v, tok.span)),
            TokenKind::Ident(ref s) if s == "true" => Some(Expr::Bool(true, tok.span)),
            TokenKind::Ident(ref s) if s == "false" => Some(Expr::Bool(false, tok.span)),
            TokenKind::Ident(s) => Some(Expr::Ident(s, tok.span)),
            TokenKind::LParen => {
                let inner = self.parse_expr(depth + 1)?;
                self.expect_kind(TokenKind::RParen, "')'")?;
                Some(inner)
            }
            _ => {
                self.err("AGL003", tok.span, "expected literal or identifier");
                None
            }
        }
    }
}

/// Compile and statically verify an AGL source policy into verified IR.
pub fn check_and_compile(src: &str) -> Result<IrProgram, Vec<Diagnostic>> {
    let tokens = lex(src)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        diags: Vec::new(),
    };

    let mut env: BTreeMap<String, BindingEntry> = BTreeMap::new();
    let mut fw_rules: Vec<IrFirewallRule> = Vec::new();
    let mut dns_rules: Vec<IrDnsRule> = Vec::new();
    let mut rule_names: BTreeSet<String> = BTreeSet::new();
    let mut version: u32 = 1;
    let mut statements = 0usize;

    while p.peek().kind != TokenKind::Eof {
        statements += 1;
        if statements > MAX_STATEMENTS {
            let sp = p.peek().span;
            p.err(
                "AGL004",
                sp,
                format!("statement count exceeds max limit of {MAX_STATEMENTS}"),
            );
            break;
        }
        let head = p.bump();
        let (kw, span) = match head.kind {
            TokenKind::Ident(s) => (s, head.span),
            _ => {
                p.err("AGL003", head.span, "expected statement keyword");
                continue;
            }
        };

        match kw.as_str() {
            "version" => {
                let vtok = p.bump();
                match vtok.kind {
                    TokenKind::Int(1) => version = 1,
                    TokenKind::Int(other) => p.err(
                        "AGL005",
                        vtok.span,
                        format!("unsupported AGL version {other}; only version 1 is supported"),
                    ),
                    _ => p.err("AGL003", vtok.span, "expected integer version number"),
                }
                let _ = p.expect_kind(TokenKind::Semicolon, "';'");
            }
            "let" => {
                let Some((name, name_span)) = p.expect_ident("binding name") else {
                    continue;
                };
                if env.contains_key(&name) {
                    p.err("AGL006", name_span, format!("duplicate binding '{name}'"));
                    skip_to_semi(&mut p);
                    continue;
                }
                let mut explicit_label: Option<Label> = None;
                if p.peek().kind == TokenKind::Colon {
                    p.bump();
                    let Some((lbl, lbl_span)) = p.expect_ident("security label") else {
                        skip_to_semi(&mut p);
                        continue;
                    };
                    match lbl.as_str() {
                        "Public" | "public" => explicit_label = Some(Label::Public),
                        "Secret" | "secret" => explicit_label = Some(Label::Secret),
                        _ => {
                            p.err(
                                "AGL007",
                                lbl_span,
                                format!("unknown security label '{lbl}' (use Public or Secret)"),
                            );
                        }
                    }
                }
                if p.expect_kind(TokenKind::Eq, "'='").is_none() {
                    skip_to_semi(&mut p);
                    continue;
                }
                let Some(expr) = p.parse_expr(0) else {
                    skip_to_semi(&mut p);
                    continue;
                };
                let _ = p.expect_kind(TokenKind::Semicolon, "';'");

                if let Some((inferred_label, val)) = eval_expr(&expr, &env, &mut p.diags) {
                    let final_label = match (explicit_label, inferred_label) {
                        (Some(Label::Public), Label::Secret) => {
                            p.err(
                                "AGL010",
                                name_span,
                                format!(
                                    "cannot assign Secret value to Public binding '{name}' (illegal declassification)"
                                ),
                            );
                            Label::Secret
                        }
                        (Some(Label::Secret), _) => Label::Secret,
                        (_, l) => l,
                    };
                    env.insert(
                        name,
                        BindingEntry {
                            label: final_label,
                            val,
                            span: name_span,
                        },
                    );
                }
            }
            "emit" | "log" | "export" => {
                let Some(expr) = p.parse_expr(0) else {
                    skip_to_semi(&mut p);
                    continue;
                };
                let _ = p.expect_kind(TokenKind::Semicolon, "';'");
                if let Some((label, _)) = eval_expr(&expr, &env, &mut p.diags) {
                    if label == Label::Secret {
                        p.err(
                            "AGL010",
                            expr.span(),
                            format!("'{kw}' cannot output Secret-tainted expression"),
                        );
                    }
                }
            }
            "firewall" => {
                let Some((rule_name, name_span)) = p.expect_ident("firewall rule name") else {
                    continue;
                };
                if !rule_names.insert(format!("fw:{rule_name}")) {
                    p.err(
                        "AGL006",
                        name_span,
                        format!("duplicate firewall rule '{rule_name}'"),
                    );
                }
                if p.expect_kind(TokenKind::LBrace, "'{'").is_none() {
                    continue;
                }
                let fields = parse_block(&mut p, &env);
                if let Some(rule) = build_firewall_rule(rule_name, name_span, fields, &mut p.diags)
                {
                    fw_rules.push(rule);
                }
            }
            "dns" => {
                let Some((rule_name, name_span)) = p.expect_ident("dns rule name") else {
                    continue;
                };
                if !rule_names.insert(format!("dns:{rule_name}")) {
                    p.err(
                        "AGL006",
                        name_span,
                        format!("duplicate dns rule '{rule_name}'"),
                    );
                }
                if p.expect_kind(TokenKind::LBrace, "'{'").is_none() {
                    continue;
                }
                let fields = parse_block(&mut p, &env);
                if let Some(rule) = build_dns_rule(rule_name, name_span, fields, &mut p.diags) {
                    dns_rules.push(rule);
                }
            }
            other => {
                p.err(
                    "AGL008",
                    span,
                    format!("unknown statement or forbidden operation '{other}'"),
                );
                skip_to_semi(&mut p);
            }
        }
    }

    if !p.diags.is_empty() {
        return Err(p.diags);
    }

    let bindings = env
        .into_iter()
        .map(|(name, e)| IrBinding {
            name,
            label: e.label,
            kind: e.val.kind(),
            span: e.span,
        })
        .collect();

    Ok(IrProgram {
        version,
        bindings,
        firewall_rules: fw_rules,
        dns_rules,
    })
}

fn skip_to_semi(p: &mut Parser) {
    while !matches!(p.peek().kind, TokenKind::Semicolon | TokenKind::Eof) {
        p.bump();
    }
    if p.peek().kind == TokenKind::Semicolon {
        p.bump();
    }
}

fn parse_block(
    p: &mut Parser,
    env: &BTreeMap<String, BindingEntry>,
) -> BTreeMap<String, (Label, TypedValue, Span)> {
    let mut fields = BTreeMap::new();
    while !matches!(p.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
        let Some((key, kspan)) = p.expect_ident("field name") else {
            break;
        };
        if p.expect_kind(TokenKind::Eq, "'='").is_none() {
            skip_to_semi(p);
            continue;
        }
        let Some(expr) = p.parse_expr(0) else {
            skip_to_semi(p);
            continue;
        };
        let _ = p.expect_kind(TokenKind::Semicolon, "';'");
        if let Some((label, val)) = eval_expr(&expr, env, &mut p.diags) {
            if label == Label::Secret {
                p.err(
                    "AGL010",
                    expr.span(),
                    format!("field '{key}' cannot use Secret-tainted value"),
                );
            }
            if fields.contains_key(&key) {
                p.err("AGL006", kspan, format!("duplicate field '{key}'"));
            }
            fields.insert(key, (label, val, kspan));
        }
    }
    let _ = p.expect_kind(TokenKind::RBrace, "'}'");
    fields
}

fn eval_expr(
    expr: &Expr,
    env: &BTreeMap<String, BindingEntry>,
    diags: &mut Vec<Diagnostic>,
) -> Option<(Label, TypedValue)> {
    match expr {
        Expr::Str(s, _) => Some((Label::Public, TypedValue::Text(s.clone()))),
        Expr::Int(v, _) => Some((Label::Public, TypedValue::Int(*v))),
        Expr::Bool(b, _) => Some((Label::Public, TypedValue::Bool(*b))),
        Expr::Ident(name, sp) => match env.get(name) {
            Some(entry) => Some((entry.label, entry.val.clone())),
            None => {
                diags.push(Diagnostic {
                    code: "AGL009",
                    span: *sp,
                    message: format!("unknown identifier '{name}'"),
                });
                None
            }
        },
        Expr::Concat(lhs, rhs, sp) => {
            let (l1, v1) = eval_expr(lhs, env, diags)?;
            let (l2, v2) = eval_expr(rhs, env, diags)?;
            let label = if l1 == Label::Secret || l2 == Label::Secret {
                Label::Secret
            } else {
                Label::Public
            };
            match (v1, v2) {
                (TypedValue::Text(a), TypedValue::Text(b)) => {
                    Some((label, TypedValue::Text(format!("{a}{b}"))))
                }
                _ => {
                    diags.push(Diagnostic {
                        code: "AGL011",
                        span: *sp,
                        message: "concatenation '+' only supports text values (implicit conversions are forbidden)".into(),
                    });
                    None
                }
            }
        }
    }
}

fn get_text(
    fields: &BTreeMap<String, (Label, TypedValue, Span)>,
    key: &str,
    diags: &mut Vec<Diagnostic>,
) -> Option<String> {
    let (_, val, sp) = fields.get(key)?;
    match val {
        TypedValue::Text(s) => Some(s.clone()),
        _ => {
            diags.push(Diagnostic {
                code: "AGL011",
                span: *sp,
                message: format!("field '{key}' must be text"),
            });
            None
        }
    }
}

fn build_firewall_rule(
    name: String,
    span: Span,
    fields: BTreeMap<String, (Label, TypedValue, Span)>,
    diags: &mut Vec<Diagnostic>,
) -> Option<IrFirewallRule> {
    let allowed = [
        "action",
        "direction",
        "proto",
        "iface",
        "src",
        "dst",
        "dport",
        "zone",
        "log",
    ];
    for (k, (_, _, ksp)) in &fields {
        if !allowed.contains(&k.as_str()) {
            diags.push(Diagnostic {
                code: "AGL008",
                span: *ksp,
                message: format!("unknown firewall rule field '{k}'"),
            });
        }
    }

    let action = get_text(&fields, "action", diags).unwrap_or_else(|| {
        diags.push(Diagnostic {
            code: "AGL012",
            span,
            message: "firewall rule missing required 'action'".into(),
        });
        String::new()
    });
    if !matches!(action.as_str(), "allow" | "drop" | "reject") && !action.is_empty() {
        diags.push(Diagnostic {
            code: "AGL012",
            span,
            message: format!("invalid firewall action '{action}'"),
        });
    }

    let direction = get_text(&fields, "direction", diags).unwrap_or_else(|| "input".into());
    if !matches!(direction.as_str(), "input" | "output" | "forward") {
        diags.push(Diagnostic {
            code: "AGL012",
            span,
            message: format!("invalid direction '{direction}'"),
        });
    }

    let proto = get_text(&fields, "proto", diags).unwrap_or_else(|| "tcp".into());
    if !matches!(proto.as_str(), "tcp" | "udp" | "icmp" | "icmpv6" | "any") {
        diags.push(Diagnostic {
            code: "AGL012",
            span,
            message: format!("invalid protocol '{proto}'"),
        });
    }

    let iface = get_text(&fields, "iface", diags);
    if let Some(ref iface_name) = iface {
        if crate::policy::validate_interface_name(iface_name).is_err() {
            diags.push(Diagnostic {
                code: "AGL012",
                span,
                message: format!("invalid interface name '{iface_name}'"),
            });
        }
    }

    let src = get_text(&fields, "src", diags);
    if let Some(ref s) = src {
        if crate::policy::parse_cidr_or_ip(s).is_err() {
            diags.push(Diagnostic {
                code: "AGL012",
                span,
                message: format!("invalid src IP/CIDR '{s}'"),
            });
        }
    }

    let dst = get_text(&fields, "dst", diags);
    if let Some(ref d) = dst {
        if crate::policy::parse_cidr_or_ip(d).is_err() {
            diags.push(Diagnostic {
                code: "AGL012",
                span,
                message: format!("invalid dst IP/CIDR '{d}'"),
            });
        }
    }

    let dport = if let Some((_, val, sp)) = fields.get("dport") {
        match val {
            TypedValue::Int(p) if (1..=65535).contains(p) => Some(*p as u16),
            _ => {
                diags.push(Diagnostic {
                    code: "AGL012",
                    span: *sp,
                    message: "field 'dport' must be integer in 1..=65535".into(),
                });
                None
            }
        }
    } else {
        None
    };

    let zone = get_text(&fields, "zone", diags);
    let log = if let Some((_, val, sp)) = fields.get("log") {
        match val {
            TypedValue::Bool(b) => *b,
            _ => {
                diags.push(Diagnostic {
                    code: "AGL011",
                    span: *sp,
                    message: "field 'log' must be bool".into(),
                });
                false
            }
        }
    } else {
        false
    };

    Some(IrFirewallRule {
        name,
        action,
        direction,
        proto,
        iface,
        src,
        dst,
        dport,
        zone,
        log,
        span,
    })
}

fn build_dns_rule(
    name: String,
    span: Span,
    fields: BTreeMap<String, (Label, TypedValue, Span)>,
    diags: &mut Vec<Diagnostic>,
) -> Option<IrDnsRule> {
    let allowed = ["action", "domain", "zone", "ttl"];
    for (k, (_, _, ksp)) in &fields {
        if !allowed.contains(&k.as_str()) {
            diags.push(Diagnostic {
                code: "AGL008",
                span: *ksp,
                message: format!("unknown dns rule field '{k}'"),
            });
        }
    }

    let action = get_text(&fields, "action", diags).unwrap_or_else(|| {
        diags.push(Diagnostic {
            code: "AGL012",
            span,
            message: "dns rule missing required 'action'".into(),
        });
        String::new()
    });
    if !matches!(
        action.as_str(),
        "allow" | "block" | "monitor" | "alert" | "rate_limit" | "temp_block"
    ) && !action.is_empty()
    {
        diags.push(Diagnostic {
            code: "AGL012",
            span,
            message: format!("invalid dns action '{action}'"),
        });
    }

    let domain = get_text(&fields, "domain", diags).unwrap_or_else(|| {
        diags.push(Diagnostic {
            code: "AGL012",
            span,
            message: "dns rule missing required 'domain'".into(),
        });
        String::new()
    });
    if !domain.is_empty() && !is_valid_domain_pattern(&domain) {
        diags.push(Diagnostic {
            code: "AGL012",
            span,
            message: format!("invalid domain pattern '{domain}'"),
        });
    }

    let zone = get_text(&fields, "zone", diags);
    let ttl = if let Some((_, val, sp)) = fields.get("ttl") {
        match val {
            TypedValue::Int(t) if (0..=86400).contains(t) => Some(*t as u32),
            _ => {
                diags.push(Diagnostic {
                    code: "AGL012",
                    span: *sp,
                    message: "field 'ttl' must be integer in 0..=86400".into(),
                });
                None
            }
        }
    } else {
        None
    };

    Some(IrDnsRule {
        name,
        action,
        domain,
        zone,
        ttl,
        span,
    })
}

fn is_valid_domain_pattern(d: &str) -> bool {
    let trimmed = d.strip_prefix("*.").unwrap_or(d);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    trimmed.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_valid_firewall_and_dns_policy() {
        let src = r#"
version 1;
let lan_if: Public = "lan0";
let prefix: Public = "192.168.10";
let subnet: Public = prefix + ".0/24";
firewall allow_https {
    action = "allow";
    direction = "forward";
    proto = "tcp";
    iface = lan_if;
    src = subnet;
    dport = 443;
    log = true;
}
dns block_bad {
    action = "block";
    domain = "*.malicious.example";
    zone = "lan";
    ttl = 300;
}
emit "policy-ok";
"#;
        let ir = check_and_compile(src).expect("should compile");
        assert_eq!(ir.firewall_rules.len(), 1);
        assert_eq!(ir.firewall_rules[0].src.as_deref(), Some("192.168.10.0/24"));
        assert_eq!(ir.dns_rules.len(), 1);
    }

    #[test]
    fn rejects_direct_and_indirect_secret_leak() {
        let direct = r#"
let api_key: Secret = "super-secret";
emit api_key;
"#;
        let err = check_and_compile(direct).unwrap_err();
        assert!(err.iter().any(|d| d.code == "AGL010"));

        let indirect = r#"
let api_key: Secret = "super-secret";
let derived = "prefix:" + api_key;
let leaked: Public = derived;
"#;
        let err2 = check_and_compile(indirect).unwrap_err();
        assert!(err2.iter().any(|d| d.code == "AGL010"));

        let fw_leak = r#"
let tok: Secret = "eth0";
firewall bad {
    action = "allow";
    iface = tok;
}
"#;
        let err3 = check_and_compile(fw_leak).unwrap_err();
        assert!(err3.iter().any(|d| d.code == "AGL010"));
    }

    #[test]
    fn rejects_unknown_ops_invalid_conversion_and_bad_cidr() {
        let src = r#"
shell "rm -rf /";
let mixed = "port=" + 443;
firewall bad {
    action = "allow";
    iface = "eth0;drop";
    src = "999.999.999.999/33";
    dport = 0;
}
"#;
        let errs = check_and_compile(src).unwrap_err();
        assert!(errs.iter().any(|d| d.code == "AGL008"));
        assert!(errs.iter().any(|d| d.code == "AGL011"));
        assert!(errs.iter().any(|d| d.code == "AGL012"));
    }

    #[test]
    fn rejects_oversized_input() {
        let big = "a".repeat(MAX_SOURCE_BYTES + 10);
        let errs = check_and_compile(&big).unwrap_err();
        assert_eq!(errs[0].code, "AGL001");
    }
}
