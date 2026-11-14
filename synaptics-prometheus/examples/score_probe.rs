//! Offline diagnostic: score a saved PGM probe against every view of a template.
//!
//! Usage: score_probe <probe.pgm> <template.tmpl>

use std::fs;

use synaptics_biometric::ConditionedImage;
use synaptics_prometheus::reconstruct::condition_onchip;
use synaptics_prometheus_qm::types::MatchLevel;
use synaptics_prometheus_qm::EnrolledTemplate;

fn read_pgm(path: &str) -> Result<(usize, usize, Vec<u8>), Box<dyn std::error::Error>> {
    let raw = fs::read(path)?;
    let mut fields = Vec::new();
    let mut i = 0usize;
    while fields.len() < 4 && i < raw.len() {
        while i < raw.len() && raw[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < raw.len() && raw[i] == b'#' {
            while i < raw.len() && raw[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let start = i;
        while i < raw.len() && !raw[i].is_ascii_whitespace() {
            i += 1;
        }
        fields.push(String::from_utf8_lossy(&raw[start..i]).to_string());
    }
    if fields.first().map(String::as_str) != Some("P5") {
        return Err("not a P5 PGM".into());
    }
    let w: usize = fields[1].parse()?;
    let h: usize = fields[2].parse()?;
    let _max: usize = fields[3].parse()?;
    while i < raw.len() && raw[i].is_ascii_whitespace() {
        i += 1;
    }
    let pixels = raw[i..].to_vec();
    if pixels.len() < w * h {
        return Err(format!("short PGM: {} < {}", pixels.len(), w * h).into());
    }
    Ok((w, h, pixels[..w * h].to_vec()))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let probe_path = std::env::args().nth(1).ok_or("usage: score_probe <probe.pgm> <template>")?;
    let template_path = std::env::args().nth(2).ok_or("missing template")?;

    let (w, h, pixels) = read_pgm(&probe_path)?;
    println!("probe={probe_path} {w}x{h}");

    let cond = condition_onchip(&pixels, None, w, h);
    let ci = ConditionedImage {
        pixels: &cond.pixels,
        width: w as u16,
        height: h as u16,
        stride: w as u16,
    };
    let probe = synaptics_prometheus_qm::extractor::extract_template(ci)?;
    println!("probe minutiae={}", probe.minutiae.len());

    let raw = fs::read(&template_path)?;
    let payload = if raw.len() > 24 && &raw[0..4] == b"SPTS" { raw[24..].to_vec() } else { raw };
    let enrolled = EnrolledTemplate::from_blob(&payload)?;
    println!("template={template_path} views={}", enrolled.views.len());

    let mut best = (0u32, 0usize);
    for (i, view) in enrolled.views.iter().enumerate() {
        let d = synaptics_prometheus_qm::matcher::diagnose(&probe, view, MatchLevel::Level1, w as i32, h as i32);
        println!(
            "  view[{i}]: score={:4}/{} anchors={:2} cons={} matched={}",
            d.score, d.threshold, d.anchor_count, d.consensus.found, d.decision
        );
        if d.score > best.0 {
            best = (d.score, i);
        }
    }
    println!("BEST: score={} view={}", best.0, best.1);
    Ok(())
}