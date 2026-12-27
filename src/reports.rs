//! AEGIS Reports — Pure-Rust real A4 PDF generator (`#![forbid(unsafe_code)]`, zero external deps,
//! zero remote HTML/SSRF). Draws real vector bar/line charts with PDF path operators,
//! supports 6-language WinAnsi localization, records SHA-256 hash, stores in `/var/lib/aegis/reports/`.
#![forbid(unsafe_code)]

use crate::auth::now_epoch;
use crate::json::{obj, Value};
use crate::store::atomic_write_file;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const REPORTS_DIR: &str = "/var/lib/aegis/reports";

pub struct PdfLabels {
    pub period: &'static str,
    pub summary_hdr: &'static str,
    pub chart_hdr: &'static str,
    pub footer1: &'static str,
    pub footer2: &'static str,
    pub report_prefix: &'static str,
    pub unavailable: &'static str,
    pub ok_word: &'static str,
    pub degraded_word: &'static str,
}

pub fn labels_for_locale(locale: &str) -> PdfLabels {
    match locale {
        "pt-BR" => PdfLabels {
            period: "Período",
            summary_hdr: "Resumo Executivo e Evidências Reais",
            chart_hdr: "Gráfico Vetorial de Cobertura e Métricas Reais",
            footer1: "Classificação: On-Premises Confidencial | Motor Rust AEGIS Reports sem LLM externo ou rastreadores.",
            footer2: "Metodologia: dados ausentes são marcados como indisponíveis, nunca zerados. HyperLayer L8-L10 são domínios AEGIS.",
            report_prefix: "Relatório",
            unavailable: "indisponível",
            ok_word: "OK",
            degraded_word: "DEGRADADO",
        },
        "pt-PT" => PdfLabels {
            period: "Período",
            summary_hdr: "Resumo Executivo e Evidências Reais",
            chart_hdr: "Gráfico Vetorial de Cobertura e Métricas Reais",
            footer1: "Classificação: On-Premises Confidencial | Motor Rust AEGIS Reports sem LLM externo ou rastreadores.",
            footer2: "Metodologia: dados em falta são marcados como indisponíveis, nunca zerados. HyperLayer L8-L10 são domínios AEGIS.",
            report_prefix: "Relatório",
            unavailable: "indisponível",
            ok_word: "OK",
            degraded_word: "DEGRADADO",
        },
        "es-ES" => PdfLabels {
            period: "Período",
            summary_hdr: "Resumen Ejecutivo y Evidencias Reales",
            chart_hdr: "Gráfico Vectorial de Cobertura y Métricas Reales",
            footer1: "Clasificación: On-Premises Confidencial | Motor Rust AEGIS Reports sin LLM externo ni rastreadores.",
            footer2: "Metodología: los datos ausentes se marcan como no disponibles, nunca como cero. HyperLayer L8-L10 son dominios AEGIS.",
            report_prefix: "Informe",
            unavailable: "no disponible",
            ok_word: "OK",
            degraded_word: "DEGRADADO",
        },
        "de-DE" => PdfLabels {
            period: "Zeitraum",
            summary_hdr: "Management-Zusammenfassung und reale Nachweise",
            chart_hdr: "Vektordiagramm der Abdeckung und realen Messwerte",
            footer1: "Klassifizierung: On-Premises Vertraulich | Lokale Rust-Engine AEGIS Reports ohne externe KI oder Tracker.",
            footer2: "Methodik: Fehlende Werte werden als nicht verfügbar markiert, niemals genullt. HyperLayer L8-L10 sind AEGIS-Domänen.",
            report_prefix: "Bericht",
            unavailable: "nicht verfügbar",
            ok_word: "OK",
            degraded_word: "BEEINTRÄCHTIGT",
        },
        "fr-FR" => PdfLabels {
            period: "Période",
            summary_hdr: "Synthèse exécutive et preuves réelles",
            chart_hdr: "Graphique vectoriel de couverture et métriques réelles",
            footer1: "Classification : On-Premises Confidentiel | Moteur Rust AEGIS Reports sans LLM externe ni traceurs.",
            footer2: "Méthodologie : les données absentes sont indiquées indisponibles, jamais mises à zéro. HyperLayer L8-L10 sont des domaines AEGIS.",
            report_prefix: "Rapport",
            unavailable: "indisponible",
            ok_word: "OK",
            degraded_word: "DÉGRADÉ",
        },
        _ => PdfLabels {
            period: "Period",
            summary_hdr: "Executive Summary and Real Evidence",
            chart_hdr: "Vector Coverage Chart and Real Metrics",
            footer1: "Classification: On-Premises Confidential | Local Rust AEGIS Reports engine without external LLM or trackers.",
            footer2: "Methodology: missing values are marked unavailable, never zeroed. HyperLayer L8-L10 are AEGIS domains, not OSI.",
            report_prefix: "Report",
            unavailable: "unavailable",
            ok_word: "OK",
            degraded_word: "DEGRADED",
        },
    }
}

fn pdf_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '–' | '—' => out.push('-'),
            '€' => out.push_str("\\200"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            c if (c as u32) >= 0xA0 && (c as u32) <= 0xFF => {
                out.push_str(&format!("\\{:03o}", c as u32));
            }
            _ => out.push(' '),
        }
    }
    out
}

/// Generate a standards-compliant A4 PDF (595x842 pt) with vector chart bars in the given locale.
pub fn build_a4_pdf_localized(
    locale: &str,
    title: &str,
    period_label: &str,
    summary_lines: &[String],
    chart_bars: &[(String, f64)],
) -> Vec<u8> {
    let lbls = labels_for_locale(locale);
    let mut stream = String::new();
    stream.push_str("0.059 0.090 0.165 rg 0 762 595 80 re f\n");
    stream.push_str("0.031 0.569 0.698 rg 0 758 595 4 re f\n");
    stream.push_str("1 1 1 rg BT /F2 20 Tf 40 800 Td (AEGIS AI Firewall) Tj ET\n");
    stream.push_str(&format!("0.40 0.91 0.98 rg BT /F1 10 Tf 40 780 Td ({}) Tj ET\n", pdf_escape(title)));
    stream.push_str(&format!(
        "0.80 0.85 0.92 rg BT /F1 9 Tf 380 780 Td ({}: {}) Tj ET\n",
        pdf_escape(lbls.period),
        pdf_escape(period_label)
    ));

    stream.push_str(&format!(
        "0.059 0.090 0.165 rg BT /F2 12 Tf 40 726 Td ({}) Tj ET\n",
        pdf_escape(lbls.summary_hdr)
    ));
    stream.push_str("0.88 0.91 0.94 RG 0.8 w 40 720 m 555 720 l S\n");
    let mut y: i32 = 700;
    for line in summary_lines.iter().take(20) {
        stream.push_str(&format!("0.15 0.20 0.28 rg BT /F1 9.5 Tf 44 {y} Td ({}) Tj ET\n", pdf_escape(line)));
        y -= 15;
    }

    let chart_top = (y - 26).max(290);
    stream.push_str(&format!(
        "0.059 0.090 0.165 rg BT /F2 12 Tf 40 {chart_top} Td ({}) Tj ET\n",
        pdf_escape(lbls.chart_hdr)
    ));
    let mut by = chart_top - 22;
    for (lbl, val) in chart_bars.iter().take(12) {
        let clamped = val.clamp(0.0, 100.0);
        let bar_w = clamped * 3.1;
        stream.push_str(&format!("0.20 0.25 0.33 rg BT /F1 8.5 Tf 44 {} Td ({}) Tj ET\n", by + 3, pdf_escape(lbl)));
        stream.push_str(&format!("0.91 0.93 0.95 rg 180 {by} 310 11 re f\n"));
        if clamped >= 70.0 {
            stream.push_str("0.031 0.569 0.698 rg ");
        } else if clamped >= 35.0 {
            stream.push_str("0.851 0.467 0.024 rg ");
        } else {
            stream.push_str("0.863 0.149 0.149 rg ");
        }
        stream.push_str(&format!("180 {by} {bar_w:.1} 11 re f\n"));
        stream.push_str(&format!("0.10 0.15 0.22 rg BT /F1 8 Tf 500 {} Td ({:.0}%) Tj ET\n", by + 3, clamped));
        by -= 18;
    }

    stream.push_str("0.88 0.91 0.94 RG 0.5 w 40 58 m 555 58 l S\n");
    stream.push_str(&format!("0.39 0.45 0.55 rg BT /F1 7.2 Tf 40 44 Td ({}) Tj ET\n", pdf_escape(lbls.footer1)));
    stream.push_str(&format!("0.39 0.45 0.55 rg BT /F1 7.2 Tf 40 32 Td ({}) Tj ET\n", pdf_escape(lbls.footer2)));

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");
    let mut offsets = vec![0usize];

    let push_obj = |pdf: &mut Vec<u8>, offsets: &mut Vec<usize>, num: usize, body: &[u8]| {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    };

    push_obj(&mut pdf, &mut offsets, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
    push_obj(&mut pdf, &mut offsets, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    push_obj(&mut pdf, &mut offsets, 3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>");
    push_obj(&mut pdf, &mut offsets, 4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
    push_obj(&mut pdf, &mut offsets, 5, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>");
    let content_body = format!("<< /Length {} >>\nstream\n{}endstream", stream.len(), stream);
    push_obj(&mut pdf, &mut offsets, 6, content_body.as_bytes());

    let xref_pos = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len()).as_bytes());
    for off in offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n", offsets.len()).as_bytes());
    pdf
}

pub fn build_a4_pdf(
    title: &str,
    period_label: &str,
    summary_lines: &[String],
    chart_bars: &[(String, f64)],
) -> Vec<u8> {
    build_a4_pdf_localized("en-US", title, period_label, summary_lines, chart_bars)
}

pub const REPORT_TYPES: &[&str] = &[
    "executive_summary",
    "firewall_performance",
    "dns_intelligence",
    "threat_detection",
    "ai_defense",
    "quantum_ready",
    "high_availability",
    "wan_availability",
    "app_load_balancing",
    "autonomous_recovery",
    "kernel_lifecycle",
    "competitive_benchmark",
    "stability_72h",
    "phase18_acceptance",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Pdf,
    Csv,
    Json,
}

impl ReportFormat {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "csv" => ReportFormat::Csv,
            "json" => ReportFormat::Json,
            _ => ReportFormat::Pdf,
        }
    }

    pub fn ext(self) -> &'static str {
        match self {
            ReportFormat::Pdf => "pdf",
            ReportFormat::Csv => "csv",
            ReportFormat::Json => "json",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            ReportFormat::Pdf => "application/pdf",
            ReportFormat::Csv => "text/csv; charset=utf-8",
            ReportFormat::Json => "application/json; charset=utf-8",
        }
    }
}

fn csv_escape(s: &str) -> String {
    let clean: String = s.chars().filter(|c| !c.is_control() || *c == ' ').collect();
    let safe = if clean.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{clean}")
    } else {
        clean
    };
    if safe.contains(',') || safe.contains('"') {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

pub fn build_csv_report(
    locale: &str,
    report_type: &str,
    period: &str,
    summary_lines: &[String],
    chart_bars: &[(String, f64)],
) -> Vec<u8> {
    let lbls = labels_for_locale(locale);
    let mut out = String::from("section,key,value,locale,period,report_type\n");
    for (idx, line) in summary_lines.iter().enumerate() {
        out.push_str(&format!(
            "summary,item_{},{},{},{},{}\n",
            idx + 1,
            csv_escape(line),
            csv_escape(locale),
            csv_escape(period),
            csv_escape(report_type)
        ));
    }
    for (k, v) in chart_bars {
        out.push_str(&format!(
            "metric,{},{:.2},{},{},{}\n",
            csv_escape(k),
            v,
            csv_escape(locale),
            csv_escape(period),
            csv_escape(report_type)
        ));
    }
    out.push_str(&format!(
        "methodology,note,{},{},{},{}\n",
        csv_escape(lbls.footer2),
        csv_escape(locale),
        csv_escape(period),
        csv_escape(report_type)
    ));
    out.into_bytes()
}

pub fn build_json_report(
    locale: &str,
    report_type: &str,
    period: &str,
    summary_lines: &[String],
    chart_bars: &[(String, f64)],
) -> Vec<u8> {
    let lbls = labels_for_locale(locale);
    let metrics: Vec<Value> = chart_bars
        .iter()
        .map(|(k, v)| obj(vec![("name", Value::String(k.clone())), ("value", Value::Number(*v))]))
        .collect();
    let v = obj(vec![
        ("report_type", Value::String(report_type.into())),
        ("locale", Value::String(locale.into())),
        ("period", Value::String(period.into())),
        ("generated_at", Value::Number(now_epoch() as f64)),
        (
            "summary",
            Value::Array(summary_lines.iter().cloned().map(Value::String).collect()),
        ),
        ("metrics", Value::Array(metrics)),
        ("methodology_note", Value::String(lbls.footer2.into())),
        ("unavailable_label", Value::String(lbls.unavailable.into())),
    ]);
    v.to_json_string().into_bytes()
}

pub fn generate_and_store_formatted(
    locale: &str,
    report_type: &str,
    format: ReportFormat,
    period: &str,
    summary_lines: &[String],
    chart_bars: &[(String, f64)],
) -> Result<Value, String> {
    let dir = PathBuf::from(REPORTS_DIR);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let safe_type: String = report_type.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(32).collect();
    let safe_loc: String = locale.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(10).collect();
    let ts = now_epoch();
    let lbls = labels_for_locale(locale);
    let rtype = if safe_type.is_empty() { "executive_summary" } else { &safe_type };
    let loc = if safe_loc.is_empty() { "en-US" } else { &safe_loc };
    let ext = format.ext();
    let id = format!("aegis-{rtype}-{loc}-{ext}-{ts}");
    let out_path = dir.join(format!("{id}.{ext}"));
    let bytes = match format {
        ReportFormat::Pdf => build_a4_pdf_localized(locale, &format!("{}: {}", lbls.report_prefix, rtype), period, summary_lines, chart_bars),
        ReportFormat::Csv => build_csv_report(loc, rtype, period, summary_lines, chart_bars),
        ReportFormat::Json => build_json_report(loc, rtype, period, summary_lines, chart_bars),
    };
    atomic_write_file(&out_path, &bytes, Some(0o640)).map_err(|e| e.to_string())?;
    let sha = Command::new("sha256sum")
        .arg(&out_path)
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).split_whitespace().next().map(str::to_string))
        .unwrap_or_default();
    Ok(obj(vec![
        ("id", Value::String(id.clone())),
        ("type", Value::String(rtype.into())),
        ("format", Value::String(ext.into())),
        ("locale", Value::String(loc.into())),
        ("period", Value::String(period.into())),
        ("created_at", Value::Number(ts as f64)),
        ("size_bytes", Value::Number(bytes.len() as f64)),
        ("sha256", Value::String(sha)),
        ("download_url", Value::String(format!("/api/v1/reports/{id}/download"))),
    ]))
}

pub fn generate_and_store_localized(
    locale: &str,
    report_type: &str,
    period: &str,
    summary_lines: &[String],
    chart_bars: &[(String, f64)],
) -> Result<Value, String> {
    generate_and_store_formatted(locale, report_type, ReportFormat::Pdf, period, summary_lines, chart_bars)
}

pub fn generate_and_store(
    report_type: &str,
    period: &str,
    summary_lines: &[String],
    chart_bars: &[(String, f64)],
) -> Result<Value, String> {
    generate_and_store_localized("en-US", report_type, period, summary_lines, chart_bars)
}

pub fn list_reports() -> Vec<Value> {
    let Ok(rd) = fs::read_dir(REPORTS_DIR) else { return Vec::new() };
    let mut items = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if matches!(ext, "pdf" | "csv" | "json") {
            let id = p.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
            let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
            items.push(obj(vec![
                ("id", Value::String(id.clone())),
                ("format", Value::String(ext.into())),
                ("size_bytes", Value::Number(sz as f64)),
                ("download_url", Value::String(format!("/api/v1/reports/{id}/download"))),
            ]));
        }
    }
    items
}

pub fn read_report_artifact(id: &str) -> Result<(Vec<u8>, &'static str, &'static str), String> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
        return Err("invalid report id".into());
    }
    for fmt in [ReportFormat::Pdf, ReportFormat::Csv, ReportFormat::Json] {
        let path = Path::new(REPORTS_DIR).join(format!("{id}.{}", fmt.ext()));
        if let Ok(bytes) = fs::read(&path) {
            return Ok((bytes, fmt.content_type(), fmt.ext()));
        }
    }
    Err("report not found".into())
}

pub fn read_report_pdf(id: &str) -> Result<Vec<u8>, String> {
    let (bytes, _, _) = read_report_artifact(id)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_a4_pdf_with_vector_chart() {
        for loc in ["en-US", "pt-BR", "pt-PT", "es-ES", "de-DE", "fr-FR"] {
            let lbls = labels_for_locale(loc);
            let pdf = build_a4_pdf_localized(
                loc,
                &format!("{}: Executive", lbls.report_prefix),
                "7d",
                &["VM 104: online".into(), "AGP v1.2".into()],
                &[("L3 Network".into(), 80.0), ("L2 Data Link".into(), 45.0)],
            );
            let text = String::from_utf8_lossy(&pdf);
            assert!(text.starts_with("%PDF-1.4"));
            assert!(text.contains("/Encoding /WinAnsiEncoding"));
            assert!(text.contains("/MediaBox [0 0 595 842]"));
            assert!(text.contains("%%EOF"));
            assert!(text.contains("L3 Network"));

            let csv = build_csv_report(loc, "phase18_acceptance", "7d", &["VM 104: online".into()], &[("Throughput".into(), 99.5)]);
            let csv_str = String::from_utf8(csv).unwrap();
            assert!(csv_str.starts_with("section,key,value,locale,period,report_type\n"));
            assert!(csv_str.contains("Throughput,99.50"));

            let json_bytes = build_json_report(loc, "phase18_acceptance", "7d", &["VM 104: online".into()], &[("Throughput".into(), 99.5)]);
            let json_str = String::from_utf8(json_bytes).unwrap();
            assert!(json_str.contains("\"report_type\":\"phase18_acceptance\""));
            assert!(json_str.contains("\"unavailable_label\""));
        }
        let inj = build_csv_report("en-US", "test", "24h", &["=CMD|'/C calc'!A0".into(), "+1+1".into(), "@SUM(1,1)".into()], &[]);
        let inj_s = String::from_utf8(inj).unwrap();
        assert!(inj_s.contains("'=CMD"));
        assert!(inj_s.contains("'+1+1"));
        assert!(inj_s.contains("'@SUM"));
        assert_eq!(REPORT_TYPES.len(), 14);
    }
}
