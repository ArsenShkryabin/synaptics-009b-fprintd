//! Offline diagnostic: keep only template views with at least N minutiae.
//!
//! Usage: filter_template <input.tmpl> <output-store-root> <min-minutiae>
//!
//! Writes `<output-store-root>/1000/07.tmpl` in the normal SPTS container, so
//! `verify_diag` can score against it without touching the live template.

use std::fs;
use std::path::Path;

use synaptics_prometheus::template_store::TemplateStore;
use synaptics_prometheus_qm::EnrolledTemplate;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = std::env::args().nth(1).ok_or("usage: filter_template <in> <out-root> <min>")?;
    let output_root = std::env::args().nth(2).ok_or("missing output root")?;
    let min: usize = std::env::args().nth(3).ok_or("missing min minutiae")?.parse()?;

    let raw = fs::read(Path::new(&input))?;
    let payload = if raw.len() > 24 && &raw[0..4] == b"SPTS" { raw[24..].to_vec() } else { raw };
    let enrolled = EnrolledTemplate::from_blob(&payload)?;

    let mut kept = Vec::new();
    for (i, view) in enrolled.views.iter().enumerate() {
        if view.minutiae.len() >= min {
            println!("keep view[{i}]: {} minutiae", view.minutiae.len());
            kept.push(view.clone());
        } else {
            println!("drop view[{i}]: {} minutiae", view.minutiae.len());
        }
    }
    if kept.is_empty() {
        return Err("no views left after filtering".into());
    }

    let filtered = EnrolledTemplate { views: kept };
    let blob = filtered.to_blob()?;
    let store = TemplateStore::open(&output_root)?;
    store.store(1000, 7, &blob)?;
    println!(
        "wrote {}/1000/07.tmpl: views={} bytes={}",
        output_root,
        filtered.views.len(),
        blob.len()
    );
    Ok(())
}